#!/bin/sh
# Compiling this file is most of the time a run takes, and Python caches compiled code only
# for modules it imports, never for the file it starts with. So /bin/sh runs the statement
# below: it starts Python (isolated, without site) with a small loader that keeps the
# compiled pentrail in ~/.cache/pentrail and runs it from there: a hook call takes about
# 0.13 s instead of 0.34 s. To Python it is just a string; 'python3 pentrail.py' works
# as before.
"exec" "python3" "-I" "-S" "-c" """
import sys
def boot():
    import os, marshal, zlib
    f = os.path.abspath(sys.argv[1])
    st = os.stat(f)
    key = (os.path.realpath(f), st.st_mtime_ns, st.st_size, sys.version)
    d = os.path.join(os.environ.get('XDG_CACHE_HOME') or os.path.join(os.path.expanduser('~'), '.cache'), 'pentrail')
    c = os.path.join(d, '%08x-%s.code' % (zlib.crc32(key[0].encode()), sys.implementation.cache_tag))
    def mine(p):
        s = os.stat(p)
        return s.st_uid == os.getuid() and not s.st_mode & 0o022
    try:
        if mine(d) and mine(c):
            with open(c, 'rb') as h:
                k, code = marshal.load(h)
            if k == key:
                return f, code
    except Exception:
        pass
    with open(f, 'rb') as h:
        code = compile(h.read(), f, 'exec', dont_inherit=True)
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
        if mine(d):
            t = '%s.%d.tmp' % (c, os.getpid())
            with os.fdopen(os.open(t, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'wb') as h:
                marshal.dump((key, code), h)
            os.replace(t, c)
    except OSError:
        pass
    return f, code
f, code = boot()
m = type(sys)('__main__')
m.__file__ = f
sys.modules['__main__'] = m
sys.argv = [f] + sys.argv[2:]
exec(code, m.__dict__)
""" "$0" "$@"
"exit" "127"
"""pentrail - the pentest logbook.

Starts an engagement (VPN + a project folder laid out by methodology phase) and
then keeps the paperwork for you: a timestamped logbook, a Markdown working doc
per phase (scope, enum, foothold, privesc, lateral, report) whose auto blocks fill
themselves, finding files that become the report, and a scope guard.
`pentrail capture` records the shell you work in. It notes every command with its
time, stops commands aimed outside the scope, and reads the output of every
command that touches a target: ports, services, web paths, hostnames and leads,
each kept with the command that found it. For labs, engagements and bug bounty
programs you are authorized to test (HTB, OffSec, a scoped client engagement).

Pure Python 3, standard library only.
"""
import base64
import fnmatch
import functools
import hashlib
import io
import ipaddress
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit
try:
    import fcntl                # POSIX: the project lock, see locked()
except ImportError:
    fcntl = None

VERSION = "1.10.0"              # SemVer MAJOR.MINOR.PATCH; bump per release, see CONTRIBUTING.md
SCHEMA = 2                      # state.json layout version; _migrate() upgrades older files
HOME = Path.home()
CONFIG_FILE = Path(os.environ.get("PENTRAIL_CONFIG", HOME / ".config" / "pentrail" / "config.json"))
STATE_DIR = Path(os.environ.get("XDG_STATE_HOME", HOME / ".local" / "state")) / "pentrail"
PID_FILE = STATE_DIR / "openvpn.pid"
LOG_FILE = STATE_DIR / "openvpn.log"
LAST_VPN_FILE = STATE_DIR / "last_vpn"
CURRENT_FILE = STATE_DIR / "current"
CAPTURE_MARKER = STATE_DIR / "capture.json"
HOOK_DIR = STATE_DIR / "hook"                 # rc files the capture shell loads (scope guard)
REDACT_FILE = CONFIG_FILE.parent / "redact"   # operator's own secrets, stored as hashes
CACHE_DIR = Path(os.environ.get("XDG_CACHE_HOME") or HOME / ".cache") / "pentrail"   # compiled pentrail (top of file)

DEFAULTS = {
    "base_dir": str(HOME / "pentests"),
    "vpn_dir": str(HOME / "vpn"),
    "default_vpn": "",        # fixed .ovpn; empty = last used, or pick from vpn_dir
    "connect_timeout": 30,    # seconds to wait for the tunnel
    "vpn_iface": "tun0",      # fallback if the interface is not in the log
    "stale_minutes": 25,      # nudge in 'next' when you've logged nothing for this long
    "termshot_cmd": "termshot",  # renderer for 'pentrail shot' terminal screenshots
    "web_tool": "feroxbuster",   # directory brute-forcer used in 'next' (feroxbuster/ffuf/gobuster)
    "wordlist": "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
    "src_repo": "",           # git checkout to pull from on 'pentrail update' (set by setup/update)
    "scope_guard": "strict",  # capture shell: strict = stop commands aimed outside scope, warn, off
    "scope_allow": "",        # extra hosts that are never targets (comma-separated), e.g. your VPS
    "author": "",             # tester name on the report
    "pete_rules": "off",      # on = new projects' scope.md gets the PeTe rules (what an AI assistant may run)
    "auto_shot": "off",       # on = in a capture, every command that finds something is kept as a screenshot
    "ai_auto": "off",         # on = 'pentrail new' also installs PeTe, the AI layer (as with --ai)
}
INT_KEYS = ("connect_timeout", "stale_minutes")
ONOFF_KEYS = ("pete_rules", "auto_shot", "ai_auto")
GUARD_MODES = ("strict", "warn", "off")

# Tools pentrail knows about, used by both 'doctor' (report) and 'setup' (install).
# Each row: command on $PATH, Debian/Kali apt package (None = not from apt), group.
#   core   - needed for the VPN + capture workflow itself
#   enum   - enumeration tools 'next' suggests; install the ones you use
#   extra  - optional, not installed from apt (see the note in TOOL_NOTES)
TOOLS = [
    ("openvpn",      "openvpn",       "core"),
    ("ip",           "iproute2",      "core"),
    ("ping",         "iputils-ping",  "core"),
    ("script",       "bsdutils",      "core"),
    ("termshot",     None,            "extra"),
    ("nmap",         "nmap",          "enum"),
    ("feroxbuster",  "feroxbuster",   "enum"),
    ("ffuf",         "ffuf",          "enum"),
    ("gobuster",     "gobuster",      "enum"),
    ("nikto",        "nikto",         "enum"),
    ("enum4linux-ng","enum4linux-ng", "enum"),
    ("smbclient",    "smbclient",     "enum"),
    ("snmpwalk",     "snmp",          "enum"),
    ("ldapsearch",   "ldap-utils",    "enum"),
    ("netexec",      "netexec",       "enum"),
    ("crackmapexec", "crackmapexec",  "enum"),
    ("hydra",        "hydra",         "enum"),
    ("hashcat",      "hashcat",       "enum"),
]
TOOL_NOTES = {
    "termshot": "github.com/homeport/termshot  (shot still saves text without it)",
}

def tools_in(group):
    return [(cmd, apt) for cmd, apt, g in TOOLS if g == group]

# Where directory/content wordlists usually live on Kali/Linux, and the filenames
# the 'next' web brute-force step wants (best first). Used by setup/doctor to find
# a usable wordlist when the configured one is missing.
WORDLIST_DIRS = [
    "/usr/share/seclists/Discovery/Web-Content",
    "/usr/share/wordlists/seclists/Discovery/Web-Content",
    "/usr/share/wordlists/dirbuster",
    "/usr/share/wordlists/dirb",
    "/usr/share/wordlists",
    "/usr/share/dirb/wordlists",
    "/usr/share/dirbuster/wordlists",
    "/usr/share/wordlists/wfuzz/general",
    "/usr/share/wfuzz/wordlist/general",
    "~/wordlists",
    "~/.local/share/wordlists",
]
WORDLIST_NAMES = [
    "directory-list-2.3-medium.txt", "directory-list-2.3-small.txt",
    "raft-medium-directories.txt", "raft-small-directories.txt",
    "raft-large-directories.txt", "common.txt", "big.txt",
    "directory-list-lowercase-2.3-medium.txt",
]

def find_wordlists(limit=15):
    """Directory/content wordlists present in the known dirs, best first and
    de-duplicated by real path. Bounded: it only globs the known dirs, never the
    whole filesystem."""
    seen, out = set(), []
    def add(p):
        try:
            if not p.is_file():
                return
            rp = p.resolve()
        except OSError:
            return
        if rp not in seen:
            seen.add(rp); out.append(p)
    dirs = [Path(os.path.expanduser(d)) for d in WORDLIST_DIRS]
    dirs = [d for d in dirs if d.is_dir()]
    for name in WORDLIST_NAMES:               # preferred names first, in order
        for d in dirs:
            add(d / name)
            for sub in sorted(d.glob(f"*/{name}")):
                add(sub)
    for d in dirs:                            # then anything else list-shaped
        for pat in ("directory-list*.txt", "raft-*-directories*.txt", "*directories*.txt"):
            for f in sorted(d.glob(pat)):
                add(f)
    return out[:limit]

IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

# ----------------------------------------------------------------------------- output
# Colours on a terminal only (never with NO_COLOR set). Symbols when the terminal
# speaks UTF-8, the classic [+] [*] [!] [-] when it does not.
_TTY = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
def _c(code): return code if _TTY else ""
R, G, Y, B, C, M, DIM, BOLD, N = (_c(x) for x in
    ("\033[31m", "\033[32m", "\033[33m", "\033[34m", "\033[36m", "\033[35m", "\033[2m", "\033[1m", "\033[0m"))
_UTF = "utf" in (getattr(sys.stdout, "encoding", None) or "").lower()
def _u(fancy, plain):
    return fancy if _UTF else plain
SYM = {"ok": _u("✔", "[+]"), "info": _u("•", "[*]"), "warn": _u("⚠", "[!]"), "err": _u("✖", "[-]"),
       "ask": _u("?", "[?]"), "next": _u("➜", "->"), "todo": _u("○", "[ ]"), "done": _u("✔", "[x]"),
       "new": _u("✚", "+"), "shot": _u("◉", "(shot)"), "run": _u("◷", "~"), "dot": _u("·", "-")}
def info(m): print(f"{B}{SYM['info']}{N} {m}")
def ok(m):   print(f"{G}{SYM['ok']}{N} {m}")
def warn(m): print(f"{Y}{SYM['warn']}{N} {m}")
def err(m):  print(f"{R}{SYM['err']}{N} {m}", file=sys.stderr)
def die(m, code=1):
    err(m); sys.exit(code)
def confirm(m):
    try:
        return input(f"{Y}{SYM['ask']}{N} {m} [y/N] ").strip().lower() in ("y", "j")
    except EOFError:
        return False
def confirm_yes(m):
    """A question whose answer is usually yes: Enter means yes."""
    try:
        return input(f"{Y}{SYM['ask']}{N} {m} [Y/n] ").strip().lower() not in ("n", "no", "nee")
    except EOFError:
        return False
def ask_text(m):
    try:
        return input(f"{Y}{SYM['ask']}{N} {m} ").strip()
    except EOFError:
        return ""

_SGR = re.compile(r"\x1b\[[0-9;]*m")
def _vlen(s):
    """Width of a line as shown: colour codes take no room."""
    return len(_SGR.sub("", s))

def box(title, rows, col=None):
    """Print rows in a rounded box with the title in its top border."""
    col = B if col is None else col
    tl, tr, bl, br, h, v = (_u("╭", "+"), _u("╮", "+"), _u("╰", "+"), _u("╯", "+"), _u("─", "-"), _u("│", "|"))
    w = max([_vlen(r) for r in rows] + [_vlen(title) + 2]) + 2
    print(f"{col}{tl}{h} {N}{BOLD}{title}{N}{col} {h * max(0, w - _vlen(title) - 3)}{tr}{N}")
    for r in rows:
        print(f"{col}{v}{N} {r}{' ' * (w - _vlen(r) - 2)} {col}{v}{N}")
    print(f"{col}{bl}{h * w}{br}{N}")

# ----------------------------------------------------------------------------- config
def load_config():
    cfg = dict(DEFAULTS)
    if CONFIG_FILE.exists():
        try:
            data = json.loads(CONFIG_FILE.read_text())
            if isinstance(data, dict):
                cfg.update(data)
            else:
                warn(f"Ignoring {CONFIG_FILE}: not a JSON object")
        except (json.JSONDecodeError, OSError) as e:
            warn(f"Could not read {CONFIG_FILE}: {e}")
    for k in ("base_dir", "vpn_dir"):
        cfg[k] = os.path.expanduser(cfg[k])
    for k in ("default_vpn", "src_repo"):
        cfg[k] = os.path.expanduser(cfg[k]) if cfg.get(k) else ""
    return cfg

def save_config(cfg):
    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(CONFIG_FILE, json.dumps(cfg, indent=2) + "\n")

def set_config(key, val):
    cfg = dict(load_config())
    cfg[key] = val
    save_config({k: cfg.get(k, DEFAULTS[k]) for k in DEFAULTS})
    CFG[key] = val

CFG = load_config()
SUDO = [] if os.geteuid() == 0 else ["sudo"]

def cfg_on(key):
    """An on/off setting (ONOFF_KEYS): on, true, yes or 1 is on."""
    return str(CFG.get(key, "off")).strip().lower() in ("on", "true", "yes", "1")

def warn_if_root():
    """Least privilege: pentrail runs as your normal user and sudo's only the few
    steps that need root. Running the whole tool via sudo makes every file and the
    capture shell root-owned, so flag it."""
    if os.geteuid() == 0 and os.environ.get("SUDO_USER"):
        warn("Running under 'sudo pentrail'. This tool is meant to run as your normal "
             "user; it elevates only the VPN and /etc/hosts steps itself. As root it "
             "writes root-owned files in ~/pentests and opens a root capture shell.")
        warn(f"Re-run without sudo:  pentrail {' '.join(sys.argv[1:])}")

def _read(path, default=""):
    try:
        return path.read_text().strip()
    except OSError:
        return default

def _now():
    return f"{datetime.now():%Y-%m-%d %H:%M:%S}"

# ----------------------------------------------------------------------------- project state
def current_dir():
    """The active project. $PENTRAIL_PROJECT (a project path or name) pins one shell
    or AI session to its project; otherwise it is the one new/use/resume chose."""
    pin = os.environ.get("PENTRAIL_PROJECT")
    if pin:
        p = resolve_project(pin)
        return p.resolve() if p else None
    d = _read(CURRENT_FILE)
    return Path(d) if d and Path(d).is_dir() else None

def require_engagement():
    d = current_dir()
    if not d:
        pin = os.environ.get("PENTRAIL_PROJECT")
        if pin:
            die(f"PENTRAIL_PROJECT={pin} is not a pentrail project (a project folder, or a "
                f"name in {CFG['base_dir']})")
        die("No active project - run 'pentrail new <name>' first")
    return d

def set_current(d):
    CURRENT_FILE.parent.mkdir(parents=True, exist_ok=True)
    CURRENT_FILE.write_text(str(d))
    pin = os.environ.get("PENTRAIL_PROJECT")
    if pin:
        warn(f"PENTRAIL_PROJECT={pin} pins this shell to its project; {Path(d).name} is now "
             "the active project for your other terminals.")

def _atomic_write(path, text):
    """Write via a temp file + os.replace so a crash can't corrupt the target."""
    path = Path(path)
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    tmp.write_text(text)
    os.replace(tmp, path)

def new_state():
    # hosts:    {ip, name, os, owned, added, ports[], aliases[]}  ('ip' may hold a domain)
    # names:    hostnames, vhosts and subdomains seen   {name, ip, by, added}
    # web:      web paths and URLs seen                 {host, url, status, note, by, added}
    # commands: what found things, for 'Found by'       {id, cmd, prog, ts, dur, rc, phase, file, hosts, via}
    return {"schema": SCHEMA, "target": "", "phase": "enum", "hosts": [], "vectors": [],
            "creds": [], "names": [], "web": [], "commands": [], "checks": {}, "dns": {}, "notes": [],
            "flags": [], "facts": {}, "focus": "", "ingested": {}, "repos": [], "halted": None,
            "objectives": []}

def host_entry(ip, name="", os_=""):
    return {"ip": ip, "name": name, "os": os_, "owned": False, "added": _now(),
            "ports": [], "aliases": []}

def _migrate(st):
    """Bring an older state.json up to the current layout, in memory. Nothing is
    dropped: schema 1's plain list of hostnames becomes 'names' entries."""
    for k, v in new_state().items():
        st.setdefault(k, v)
    for h in st["hosts"]:
        for k, v in host_entry("").items():
            if k != "ip":
                h.setdefault(k, v)
    for n in st.pop("hostnames", None) or []:
        if isinstance(n, str) and not any(x.get("name") == n for x in st["names"]):
            st["names"].append({"name": n, "ip": "", "by": None, "added": ""})
    st["schema"] = SCHEMA
    return st

def load_state(d):
    st = new_state()
    f = d / "state.json"
    if f.exists():
        try:
            data = json.loads(f.read_text())
            if not isinstance(data, dict):
                raise json.JSONDecodeError("state.json is not a JSON object", "", 0)
            st.update(data)
        except json.JSONDecodeError:
            # never silently discard a corrupt state; back it up so a later save
            # can't overwrite the only copy, and tell the user.
            bad = f.with_name(f"state.bad.{datetime.now():%Y%m%d_%H%M%S}.json")
            try:
                f.replace(bad)
                warn(f"state.json was unreadable; kept a copy at {bad.name}. Starting fresh "
                     "state for this project (recover entries from that file if needed).")
            except OSError:
                pass
        except OSError:
            pass
    return _migrate(st)

def save_state(d, st, docs=True):
    """Persist state and refresh the auto blocks in the project's Markdown docs."""
    _atomic_write(d / "state.json", json.dumps(st, indent=2) + "\n")
    if docs:
        sync_docs(d, st)

# Two pentrail processes on one project at once (your capture and an AI assistant's
# shots, or two terminals) must not overwrite each other's state.json, so every
# read-change-save holds the project lock. The kernel drops an flock when its
# process dies, so a crash never leaves a project locked.
_HELD = {}

@contextmanager
def locked(d, wait=60.0):
    """Hold the project's state lock. Nested calls in one process pass through."""
    key = os.path.join(str(d), ".pentrail.lock")
    if key in _HELD:
        yield
        return
    fd = None
    if fcntl is not None:
        try:
            fd = os.open(key, os.O_RDWR | os.O_CREAT, 0o600)
            deadline = time.time() + wait
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.time() > deadline:
                        warn(f"Another pentrail process has held {Path(d).name} for {int(wait)}s; "
                             "going on without waiting for it.")
                        os.close(fd)
                        fd = None
                        break
                    time.sleep(0.05)
        except OSError:                 # no lock possible here (read-only folder, ...)
            if fd is not None:
                os.close(fd)
            fd = None
    _HELD[key] = fd
    try:
        yield
    finally:
        del _HELD[key]
        if fd is not None:
            os.close(fd)                # closing it releases the lock

def with_lock(fn):
    """For commands that read, change and save state quickly: hold the active
    project's lock for the whole command (see locked())."""
    @functools.wraps(fn)
    def run(args):
        d = current_dir()
        if not d:
            return fn(args)
        with locked(d):
            return fn(args)
    return run

def _env_value(d, key):
    m = re.search(rf'^(?:export\s+)?{key}="?(.*?)"?$', _read(d / ".env"), re.M)
    return m.group(1) if m else ""

def write_env(d, target, vip=None):
    if vip is None:
        vip = _env_value(d, "VPN_IP")
    (d / ".env").write_text(f'export TARGET="{target}"\nexport VPN_IP="{vip}"\nexport ENG="{d}"\n')

def current_target():
    d = current_dir()
    if not d:
        return ""
    return load_state(d).get("target") or _env_value(d, "TARGET")

def rel(d, p):
    """A path as shown in docs and messages: relative to the project folder."""
    try:
        return os.path.relpath(str(p), str(d))
    except ValueError:
        return str(p)

# ----------------------------------------------------------------------------- project layout
# One folder per methodology phase, each with its working doc. Captures, shots and
# their evidence go to the folder of the phase you are in.
PHASES = ("scope", "enum", "foothold", "privesc", "lateral", "report")
PHASE_DIRS = {p: f"{i}-{p}" for i, p in enumerate(PHASES)}
PHASE_ALIASES = {
    "recon": "enum", "scan": "enum", "scans": "enum", "scanning": "enum", "enumeration": "enum",
    "web": "enum", "exploit": "foothold", "initial": "foothold", "access": "foothold",
    "shell": "foothold", "user": "foothold", "pe": "privesc", "priv": "privesc", "root": "privesc",
    "escalation": "privesc", "pivot": "lateral", "movement": "lateral", "ad": "lateral",
    "reporting": "report", "findings": "report",
}
SUBDIRS = [*PHASE_DIRS.values(), "1-enum/scans", "5-report/findings", "loot"]

def phase_of(word):
    w = (word or "").lower()
    return w if w in PHASES else PHASE_ALIASES.get(w)

def phase_dir(d, phase):
    return d / PHASE_DIRS.get(phase, PHASE_DIRS["enum"])

def evidence_dir(d, phase):
    p = phase_dir(d, phase) / "evidence"
    p.mkdir(parents=True, exist_ok=True)
    return p

def scan_dirs(d):
    """Where nmap and friends write their files; 'scans/' is the pre-1.2 layout."""
    return [p for p in (d / "1-enum" / "scans", d / "scans") if p.is_dir()]

def evidence_files(d):
    out = []
    for p in [*(phase_dir(d, ph) / "evidence" for ph in PHASES), d / "evidence"]:
        if p.is_dir():
            out.extend(f for f in p.rglob("*") if f.is_file())
    return sorted(out)

def ensure_layout(d, scope_assets=()):
    """Create the phase folders and the working docs that are missing. Never
    moves or overwrites anything, so it is safe on projects from older versions."""
    for sub in SUBDIRS:
        (d / sub).mkdir(parents=True, exist_ok=True)
    try:                       # loot/ and state.json hold creds: keep it private
        os.chmod(d, 0o700)
    except OSError:
        pass
    ensure_docs(d, scope_assets)

# ----------------------------------------------------------------------------- logbook
def actor(name=None):
    """Who does something, when it is not you: 'shot --by <name>', else $PENTRAIL_ACTOR
    (set by an AI assistant or a script). '' means you. Letters, digits and . _ - @
    only, so it is safe in the logbook and in the docs' tables."""
    return re.sub(r"[^A-Za-z0-9._@-]", "", name or os.environ.get("PENTRAIL_ACTOR", ""))[:32]

def log_event(kind, text, d=None, by=None):
    """Append a timestamped, typed line to the project logbook, ending in
    '(by <actor>)' when someone else did it (see actor())."""
    d = d or current_dir()
    if not d:
        return
    who = actor(by)
    text = redact_text(text)[0]          # your own secrets never reach the logbook
    f = d / "logbook.md"
    if not f.exists():
        f.write_text(f"# Logbook - {d.name}\n\n")
    with f.open("a") as fh:
        fh.write(f"- {datetime.now():%Y-%m-%d %H:%M:%S}  `{kind:<8}` {text}"
                 + (f"  (by {who})" if who else "") + "\n")

_LOG_LINE = re.compile(r"^- (\d{4}-\d\d-\d\d \d\d:\d\d):\d\d  `(\w+) *` ?(.*)$")

def log_for_tty(line):
    """A logbook line for the terminal: no Markdown, the kind in colour."""
    m = _LOG_LINE.match(line)
    if not m:
        return line[2:] if line.startswith("- ") else line
    when, kind, text = m.groups()
    col = {"vector": C, "own": G, "pivot": Y, "note": B, "scope": R, "finding": G,
           "phase": Y}.get(kind, DIM)
    return f"{DIM}{when}{N}  {col}{kind:<8}{N} " + re.sub(r"`([^`]*)`", r"\1", text)

def cmd_log(args):
    d = require_engagement()
    f = d / "logbook.md"
    if not f.exists():
        info("Logbook is empty"); return
    lines = [l for l in f.read_text().splitlines() if l.startswith("- ")]
    n = args.n or len(lines)
    for l in lines[-n:]:
        print(log_for_tty(l))

# ----------------------------------------------------------------------------- helpers (VPN plumbing)
def iface():
    m = re.findall(r"TUN/TAP device (\S+) opened", _read(LOG_FILE))
    if m:
        return m[-1]
    devs = _tun_devs()                          # no readable log: the one tun device that is up
    return next(iter(devs)) if len(devs) == 1 and CFG["vpn_iface"] not in devs else CFG["vpn_iface"]

def _tun_devs():
    """{device: IPv4} for the tun/tap devices that have an address right now."""
    out = {}
    for line in _ip(["-4", "-o", "addr", "show"]).splitlines():
        m = re.match(r"\d+:\s+(\S+?)(?:@\S+)?\s+inet (\d+\.\d+\.\d+\.\d+)", line)
        if m and m.group(1).startswith(("tun", "tap")):
            out[m.group(1)] = m.group(2)
    return out

def _ip(args):
    try:
        return subprocess.run(["ip", *args], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""

def tun_ip(dev=None):
    dev = dev or iface()
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", _ip(["-4", "-o", "addr", "show", "dev", dev]))
    return m.group(1) if m else ""

def tun_gw(dev=None):
    dev = dev or iface()
    m = re.search(r" via (\d+\.\d+\.\d+\.\d+)", _ip(["-4", "route", "show", "dev", dev]))
    return m.group(1) if m else ""

def our_pid():
    p = _read(PID_FILE)
    return int(p) if p.isdigit() else None

def process_alive(pid):
    if not pid:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True

def vpn_running():
    return process_alive(our_pid())

def openvpn_pids():
    try:
        out = subprocess.run(["pgrep", "-x", "openvpn"], capture_output=True, text=True).stdout
        return [int(x) for x in out.split()]
    except OSError:
        return []

def show_log(n=12):
    return "\n".join(_read(LOG_FILE).splitlines()[-n:])

def ping(host, count=1, wait=2, extra=None):
    cmd = ["ping", "-c", str(count), "-W", str(wait), *(extra or []), host]
    return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0

def pick_vpn(arg=None):
    if arg:
        return arg
    if CFG["default_vpn"]:
        return CFG["default_vpn"]
    last = _read(LAST_VPN_FILE)
    if last:
        return last
    files = sorted(Path(CFG["vpn_dir"]).glob("*.ovpn")) if Path(CFG["vpn_dir"]).is_dir() else []
    if not files:
        die(f"No .ovpn files in {CFG['vpn_dir']} - put them there or pass a path: pentrail up <file.ovpn>")
    if len(files) == 1:
        return str(files[0])
    for i, f in enumerate(files, 1):
        print(f"  {i}) {f.name}")
    try:
        n = int(input("Pick a VPN file: "))
    except (ValueError, EOFError):
        die("Invalid choice")
    if not 1 <= n <= len(files):      # reject 0 and negatives (which would index from the end)
        die("Invalid choice")
    return str(files[n - 1])

LOG_HINTS = [
    (r"AUTH_FAILED|certificate verify failed|VERIFY ERROR",
     "Certificate/login rejected -> download a fresh .ovpn from the platform (regenerate)."),
    (r"TLS key negotiation failed|TLS handshake failed",
     "VPN server not answering -> try the TCP variant of your .ovpn or another server; some (wifi) networks block UDP."),
    (r"RESOLVE: Cannot resolve|Temporary failure in name resolution",
     "Cannot resolve the VPN server -> check your own internet/DNS."),
    (r"Network is unreachable",
     "No route to the VPN server -> check your own internet connection."),
    (r"Inactivity timeout|ping-restart",
     "Connection keeps dropping -> same .ovpn connected on another machine? They kick each other off."),
    (r"Cannot open TUN/TAP|TUNSETIFF|/dev/net/tun",
     "Cannot create a tun device -> 'sudo modprobe tun'; in a container/VM /dev/net/tun must be available."),
    (r"route add command failed|RTNETLINK answers: File exists",
     "Route conflict -> another VPN or your own network uses the same range. Stop other VPNs."),
    (r"Options error",
     "Error in the .ovpn file -> download it again."),
]
def log_hints():
    log = show_log(200)
    for pat, msg in LOG_HINTS:
        if re.search(pat, log):
            warn(msg)

# ----------------------------------------------------------------------------- VPN
def wait_for_tunnel(before=None):
    """Wait until openvpn says it is done, or a new tun/tap device has an address while
    openvpn runs (the log can be unreadable: openvpn makes it 0600, and under sudo root's)."""
    timeout = int(CFG["connect_timeout"])
    before = before or {}
    info(f"Waiting for tunnel (max {timeout}s) ...")
    def up():
        if "Initialization Sequence Completed" in _read(LOG_FILE):
            return iface()
        new = [k for k, v in _tun_devs().items() if before.get(k) != v]
        return new[0] if new and vpn_running() else None
    for i in range(1, timeout + 1):
        time.sleep(1)
        dev = up()
        if dev:
            ok(f"Connected - {dev}: {tun_ip(dev)}")
            return True
        if i >= 3 and not vpn_running():
            err("openvpn stopped while connecting. Last log lines:")
            print(show_log()); log_hints()
            return False
    err(f"No tunnel after {timeout}s. Last log lines:")
    print(show_log()); log_hints()
    warn("openvpn keeps retrying in the background: 'pentrail status' shows when it is up, "
         "'pentrail restart' or 'pentrail down' stops it. A slow network? pentrail config connect_timeout 60")
    return False

def stop_all_openvpn():
    subprocess.run([*SUDO, "pkill", "-x", "openvpn"])
    time.sleep(2)
    if openvpn_pids():
        subprocess.run([*SUDO, "pkill", "-9", "-x", "openvpn"])
    ok("openvpn processes stopped")

def vpn_up(arg=None):
    if not shutil.which("openvpn"):
        die("openvpn is not installed (sudo apt install openvpn)")
    ovpn = os.path.realpath(os.path.expanduser(pick_vpn(arg)))
    if not os.path.isfile(ovpn):
        die(f"VPN file not found: {ovpn}")
    if vpn_running():
        ok(f"VPN already running (pid {our_pid()}, {iface()}: {tun_ip()})")
        return True
    others = openvpn_pids()
    if others:
        warn(f"openvpn already running (pid: {' '.join(map(str, others))}). "
             "Two connections at once is the most common cause of a flaky VPN.")
        if confirm("Stop existing openvpn processes?"):
            stop_all_openvpn()
        else:
            die("Aborted")
    info(f"Connecting with {os.path.basename(ovpn)} ...")
    if SUDO:
        # openvpn needs root (tun device + routing table). Prime sudo best-effort so the
        # password prompt is up front, not buried once it daemonizes. Do NOT gate on it:
        # 'sudo -v' validates general sudo and ignores command-specific NOPASSWD rules,
        # so on a box that only grants NOPASSWD for openvpn it would fail. Let the real
        # 'sudo openvpn' call below authenticate (and fail cleanly) instead.
        info("openvpn needs root; you may be asked for your sudo password.")
        try:
            subprocess.run([*SUDO, "-v"])
        except OSError:
            pass
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    LAST_VPN_FILE.write_text(ovpn)
    PID_FILE.unlink(missing_ok=True)
    LOG_FILE.unlink(missing_ok=True)
    # openvpn creates its --log as 0600: under sudo that file was root's, pentrail could not
    # read it, and 'up' timed out on a tunnel that was up. Made here, it stays yours.
    os.close(os.open(LOG_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    before = _tun_devs()
    # --daemon detaches openvpn from this terminal: it keeps running as a root
    # background process after pentrail exits or the shell closes (persistent).
    if subprocess.run([*SUDO, "openvpn", "--cd", os.path.dirname(ovpn), "--config", ovpn,
                       "--daemon", "--writepid", str(PID_FILE), "--log", str(LOG_FILE)]).returncode != 0:
        die("openvpn could not start")
    connected = wait_for_tunnel(before)
    if connected:
        print(f"  {DIM}Runs as a background daemon - stays up after this terminal closes. "
              f"'pentrail down' stops it; 'pentrail watch' keeps it alive.{N}")
    return connected

def vpn_down():
    pid = our_pid()
    if process_alive(pid):
        info(f"Stopping VPN (pid {pid}) ...")
        subprocess.run([*SUDO, "kill", str(pid)])
        for _ in range(10):
            if not process_alive(pid):
                break
            time.sleep(1)
        if process_alive(pid):
            warn("Not responding, forcing")
            subprocess.run([*SUDO, "kill", "-9", str(pid)])
        ok("VPN stopped")
    elif openvpn_pids():
        warn(f"No pentrail-started VPN, but openvpn is running (pid: {' '.join(map(str, openvpn_pids()))})")
        if confirm("Stop all openvpn processes?"):
            stop_all_openvpn()
    else:
        info("No VPN running")
    PID_FILE.unlink(missing_ok=True)

def vpn_restart(arg=None):
    if not arg:
        arg = _read(LAST_VPN_FILE) or None
    vpn_down(); time.sleep(1); vpn_up(arg)

def vpn_status():
    if vpn_running():
        dev = iface()
        ok(f"VPN active - {os.path.basename(_read(LAST_VPN_FILE))}")
        print(f"    pid       : {our_pid()}")
        print(f"    interface : {dev}")
        print(f"    your IP   : {tun_ip(dev)}")
        print(f"    gateway   : {tun_gw(dev)}")
    else:
        warn("No VPN active (via pentrail)")
        if openvpn_pids():
            warn(f"Other openvpn processes: {' '.join(map(str, openvpn_pids()))}")
    d = current_dir()
    if d:
        print()
        project_summary(d, loglines=3)

def cmd_check(args):
    target = args.ip or current_target()
    problems = 0
    print("== VPN diagnosis ==")
    n = len(openvpn_pids())
    if n == 0:
        err("openvpn not running -> pentrail up"); problems += 1
    elif n > 1:
        err(f"{n} openvpn processes active (duplicate connection) -> pentrail restart"); problems += 1
    else:
        ok("openvpn running (1 process)")
    dev = iface(); vip = tun_ip(dev)
    if vip:
        ok(f"{dev} has IP {vip}")
    else:
        err(f"{dev} has no IP -> tunnel not established"); problems += 1
    if ping("1.1.1.1", wait=2):
        ok("Internet works")
    else:
        warn("No reply from 1.1.1.1 -> check your own network")
    gw = tun_gw(dev)
    if gw:
        if ping(gw, count=2, wait=2):
            ok(f"VPN gateway {gw} reachable")
        else:
            err(f"VPN gateway {gw} not responding -> tunnel stuck, pentrail restart"); problems += 1
    if target:
        m = re.search(r"dev (\S+)", _ip(["-4", "route", "get", target]))
        via = m.group(1) if m else ""
        if via == dev:
            ok(f"Route to {target} goes via {dev}")
        else:
            err(f"Route to {target} goes via '{via or 'none'}' instead of {dev} -> "
                "wrong VPN file/lab, or route conflict with your own network")
            problems += 1
        if ping(target, count=3, wait=2):
            ok(f"Target {target} responds to ping")
            try:
                mtu = int(_read(Path(f"/sys/class/net/{dev}/mtu"), "1500"))
            except ValueError:
                mtu = 1500
            if not ping(target, wait=2, extra=["-M", "do", "-s", str(mtu - 28)]) \
               and ping(target, wait=2, extra=["-M", "do", "-s", "1000"]):
                warn("Large packets don't arrive (MTU issue). Scans hanging? "
                     "Add 'mssfix 1200' (or 'tun-mtu 1200') to your .ovpn and pentrail restart.")
        else:
            warn(f"Target {target} does not respond to ping. Possible causes:")
            print("    - box not fully booted or expired -> start/reset it on the platform, wait 1-2 min")
            print("    - IP changed after a reset -> pentrail target <new-ip>")
            print("    - your .ovpn belongs to a different lab/region than the box")
            print("    - box blocks ICMP (many Windows boxes) - it may still be reachable")
    else:
        info("No target given (pentrail check <ip>) - target check skipped")
    recent = [l for l in show_log(200).splitlines()
              if re.search(r"ERROR|error|AUTH_FAILED|TLS Error|Inactivity timeout|restarting", l)]
    if recent:
        print(); warn("Recent messages in the openvpn log:")
        for l in recent[-5:]:
            print(f"    {l}")
        log_hints()
    print()
    ok("No VPN problems found") if problems == 0 else err(f"{problems} problem(s) found")

def cmd_watch(args):
    interval = args.interval
    if SUDO:
        subprocess.run([*SUDO, "-v"])   # prime sudo so unattended restarts work
    info(f"Watching VPN every {interval}s, restart after 3 failed checks (Ctrl+C to stop)")
    fails = 0
    while True:
        if SUDO:
            subprocess.run([*SUDO, "-n", "-v"], stderr=subprocess.DEVNULL)
        healthy = vpn_running() and bool(tun_ip())
        if healthy:
            gw = tun_gw()
            if gw and not ping(gw, count=2, wait=3):
                healthy = False
        if healthy:
            if fails > 0:
                ok(f"{datetime.now():%H:%M:%S} VPN healthy again")
            fails = 0
        else:
            fails += 1
            warn(f"{datetime.now():%H:%M:%S} VPN unhealthy ({fails}/3)")
        if fails >= 3:
            warn(f"{datetime.now():%H:%M:%S} restarting VPN ...")
            log_event("vpn", "auto-restarted by watch")
            vpn_restart(); fails = 0
        time.sleep(interval)


def vpn_configured(arg=None):
    """True when 'up' has a .ovpn to use without asking (it would stop otherwise)."""
    if arg or CFG["default_vpn"] or _read(LAST_VPN_FILE):
        return True
    vd = Path(CFG["vpn_dir"])
    return vd.is_dir() and any(vd.glob("*.ovpn"))

# ----------------------------------------------------------------------------- scope
# The scope lives in 0-scope/scope.md, a doc you edit (or paste a program's scope
# into). pentrail reads the '## In scope' and '## Out of scope' sections: one asset
# per line, the first word of the line is the asset, the rest is a comment.
SCOPE_DOC = "0-scope/scope.md"

# Words that look like hostnames but are files ("notes.md", "scan.txt").
FILE_EXTS = frozenset("""
    txt log md json xml yml yaml csv tsv html htm xhtml php phtml asp aspx jsp js mjs ts css
    py pyc sh bash zsh ps1 psm1 bat cmd exe dll so dylib c h cpp hpp go rs rb pl pm java
    class jar war ear zip gz tgz tar bz2 xz 7z rar iso img bin elf deb rpm apk pdf doc
    docx xls xlsx ppt pptx odt rtf png jpg jpeg gif svg ico bmp webp bak old orig swp tmp
    conf cfg ini env key pem crt cer der csr pfx p12 pub ovpn lst list dic pcap pcapng
    cap sql db sqlite sqlite3 mdb kdbx vhd vhdx vmdk ova msi lnk vbs hta eml msg nse
    rule rules out nmap gnmap cs vb lua tf hcl toml lock map wasm md5 sha1 sha256
""".split())
# Endings accepted as a real domain in a command line (plus every two-letter country
# code). A scope entry with any other ending is still recognised exactly.
COMMON_TLDS = frozenset("""
    com net org io co dev app ai me info biz xyz online site tech cloud store shop gov edu
    mil int arpa pro name mobi asia tel travel jobs aero coop museum eu global group network
    systems solutions services digital agency company media news live blog web world email
    link click space website host hosting security bank finance money health care law tools
    software codes run page art design studio one top club vip work ltd inc llc gmbh online
    local lan home corp internal intranet localdomain test example htb thm lab box vl offsec
""".split())
LAB_TLDS = ("htb", "thm", "local", "lab", "box", "vl", "offsec", "lan", "corp", "internal")
# Never a target, so never stopped: where you fetch tools and packages from.
ALWAYS_ALLOW = ("github.com", "githubusercontent.com", "github.io", "gitlab.com", "bitbucket.org",
                "pypi.org", "pythonhosted.org", "kali.org", "debian.org", "ubuntu.com",
                "docker.io", "docker.com", "npmjs.org", "npmjs.com", "go.dev", "golang.org",
                "crates.io", "rubygems.org", "nist.gov", "mitre.org", "exploit-db.com")
SELF_NAMES = ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback")
SSH_LIKE = ("ssh", "scp", "sftp", "rsync", "ssh-copy-id", "mosh", "telnet", "sshpass")
PLACEHOLDERS = ("fuzz", "fuzz1", "fuzz2", "fuzz3", "w1", "w2", "w3", "*")

def _ip_obj(s):
    try:
        return ipaddress.ip_address(s)
    except ValueError:
        return None

_DOMAIN_FULL = re.compile(r"(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,62}")

def parse_asset(tok):
    """One scope entry: IP, CIDR, range (10.0.0.1-50), domain, *.domain or URL.
    Returns a dict with 'kind' (net|range|host|wild), 'value' and 'path', or None."""
    t = (tok or "").strip().strip("`'\"<>").rstrip(",;").rstrip(".")
    low = t.lower()
    if not low:
        return None
    if "://" in low:
        try:
            u = urlsplit(low)
            host = u.hostname or ""
        except ValueError:
            return None
        a = parse_asset(host) if host else None
        if not a:
            return None
        path = (u.path or "").rstrip("*")
        a["path"] = "" if path in ("", "/") else path
        a["raw"] = t
        return a
    if low.startswith("*."):
        dom = low[2:]
        return {"kind": "wild", "value": dom, "path": "", "raw": t} if _DOMAIN_FULL.fullmatch(dom) else None
    if "/" in low:
        try:
            net = ipaddress.ip_network(low, strict=False)
        except ValueError:
            return None
        return {"kind": "net", "net": net, "value": str(net), "path": "", "raw": t}
    m = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3}|\d{1,3})", low)
    if m:
        lo = _ip_obj(m.group(1))
        hi = _ip_obj(m.group(2)) if "." in m.group(2) else \
            _ip_obj(m.group(1).rsplit(".", 1)[0] + "." + m.group(2))
        if lo is None or hi is None or int(hi) < int(lo):
            return None
        return {"kind": "range", "lo": int(lo), "hi": int(hi), "value": low, "path": "", "raw": t}
    ip = _ip_obj(low)
    if ip is not None:
        return {"kind": "net", "net": ipaddress.ip_network(low), "value": low, "path": "", "raw": t}
    m = re.fullmatch(r"([^:]+):(\d{1,5})", low)          # host:port
    if m:
        return parse_asset(m.group(1))
    if _DOMAIN_FULL.fullmatch(low):
        return {"kind": "host", "value": low, "path": "", "raw": t}
    return None

def read_scope(d):
    """(in_entries, out_entries) parsed from 0-scope/scope.md; empty if absent."""
    text = re.sub(r"<!--.*?-->", "", _read(d / SCOPE_DOC), flags=re.S)
    inc, exc, cur = [], [], None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("#"):
            m = re.match(r"#{1,6}\s*(in|out)[\s_-]*(?:of[\s_-]*)?scope\b", s, re.I)
            cur = (inc if m.group(1).lower() == "in" else exc) if m else None
            continue
        if cur is None or not s:
            continue
        if s.startswith("|"):                       # a table row: the first cell
            cells = [c.strip() for c in s.strip("|").split("|")]
            if not cells or re.fullmatch(r":?-{2,}:?", cells[0] or "--"):
                continue
            s = cells[0]
        s = re.sub(r"^(?:[-*+]|\d+[.)])\s+", "", s)
        s = re.sub(r"^\[[ xX]\]\s+", "", s)
        a = parse_asset(s.split()[0]) if s else None
        if a:
            cur.append(a)
    return inc, exc

def etc_hosts():
    out = []
    for line in _read(HOSTS_FILE).splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) >= 2 and _ip_obj(parts[0]) is not None:
            out.append((parts[0], [n.lower() for n in parts[1:]]))
    return out

def _plausible_tld(tld):
    return (len(tld) == 2 and tld.isalpha() and tld not in FILE_EXTS) or tld in COMMON_TLDS

class Scope:
    """The project scope, plus what pentrail knows about hostnames: host aliases,
    names seen with an IP, DNS answers (state 'dns') and /etc/hosts. A name that
    resolves into the in-scope IPs is in scope; an out-of-scope name that resolves
    into them turns that IP into a conflict you have to settle."""
    def __init__(self, d=None, st=None):
        self.inc, self.exc = read_scope(d) if d else ([], [])
        st = st or {}
        self.ips_of = {}                    # name -> set of IPs it points at
        for h in st.get("hosts", []):
            for a in h.get("aliases", []):
                self._add(a, h["ip"])
        for n in st.get("names", []):
            self._add(n.get("name"), n.get("ip"))
        for name, rec in (st.get("dns") or {}).items():
            for ip in rec.get("ips", []):
                self._add(name, ip)
        if self.defined:
            for ip, names in etc_hosts():
                for n in names:
                    self._add(n, ip)
        self.domain = str((st.get("facts") or {}).get("domain", "")).lower()
        extra = [x.strip().lower() for x in str(CFG.get("scope_allow", "")).split(",") if x.strip()]
        self.allow = list(ALWAYS_ALLOW) + extra
        self.looked_up = {}                 # DNS answers fetched by this object
        self._own = None
        self._conf = None

    def _add(self, name, ip):
        if name and ip and _ip_obj(ip) is not None:
            self.ips_of.setdefault(name.lower().rstrip("."), set()).add(ip)

    def learn(self, name, ips):
        for ip in ips:
            self._add(name, ip)
        self._conf = None

    @property
    def defined(self):
        return bool(self.inc or self.exc)

    def has_ip_scope(self, which=None):
        es = self.inc + self.exc if which is None else which
        return any(e["kind"] in ("net", "range") for e in es)

    def own_ips(self):
        if self._own is None:
            ips = {"127.0.0.1", "::1", "0.0.0.0"}
            if os.environ.get("VPN_IP"):
                ips.add(os.environ["VPN_IP"])
            ips.update(re.findall(r"inet6?\s+([0-9a-fA-F.:]+)/", _ip(["-o", "addr"])))
            self._own = ips
        return self._own

    @staticmethod
    def _hit(e, host, ip, path=""):
        """True/False, or None when the host matches but the entry is limited to a
        path the command did not name."""
        k = e["kind"]
        if k == "net":
            hit = ip is not None and ip.version == e["net"].version and ip in e["net"]
        elif k == "range":
            hit = ip is not None and ip.version == 4 and e["lo"] <= int(ip) <= e["hi"]
        elif k == "host":
            hit = host == e["value"]
        else:
            hit = host.endswith("." + e["value"])
        if hit and e.get("path"):
            return path.startswith(e["path"]) if path else None
        return hit

    def listed(self, host, path=""):
        """'out' / 'in' / None from the scope entries alone (no DNS, no aliases)."""
        host = (host or "").lower().rstrip(".")
        ip = _ip_obj(host)
        if any(self._hit(e, host, ip, path) is True for e in self.exc):
            return "out"
        if any(self._hit(e, host, ip, path) is not False for e in self.inc):
            return "in"
        return None

    def entry_for(self, host):
        """The scope line that decides a host (for messages)."""
        host = host.lower().rstrip(".")
        ip = _ip_obj(host)
        for e in (*self.exc, *self.inc):
            if self._hit(e, host, ip) is not False:
                return e["raw"]
        return ""

    def _exact_in(self, ip):
        return any(e["kind"] == "net" and e["net"].num_addresses == 1 and ip in e["net"] for e in self.inc)

    def conflict_ips(self):
        """{ip: [out-of-scope names resolving to it]}, for IPs that are in scope only
        through a range. Listing such an IP on its own under In scope settles it."""
        if self._conf is None:
            self._conf = {}
            for name, ips in self.ips_of.items():
                if self.listed(name) != "out":
                    continue
                for ip in ips:
                    o = _ip_obj(ip)
                    if self.listed(ip) == "in" and not self._exact_in(o):
                        self._conf.setdefault(ip, []).append(name)
        return self._conf

    def verdict(self, host, path=""):
        """'in' | 'out' | 'conflict' | 'unknown' (not listed) | 'self' | 'allow' | 'none'."""
        if not self.defined:
            return "none"
        host = (host or "").lower().rstrip(".")
        ip = _ip_obj(host)
        if host in SELF_NAMES or (ip is not None and (ip.is_loopback or str(ip) in self.own_ips())):
            return "self"
        listed = self.listed(host, path)
        if ip is not None:
            if listed == "in" and not self._exact_in(ip) and str(ip) in self.conflict_ips():
                return "conflict"
            if listed:
                return listed
        else:
            if listed == "out":
                return "out"
            via = [self.listed(x) for x in self.ips_of.get(host, ())]
            if listed == "in":
                return "conflict" if "out" in via else "in"
            if "out" in via:
                return "out"
            if via and all(v == "in" for v in via):
                return "in"             # every address it resolves to is in scope
            if "in" in via:
                return "conflict"       # partly inside the scope: traffic may go either way
            if self.domain and (host == self.domain or host.endswith("." + self.domain)) \
                    and self.has_ip_scope(self.inc):
                return "in"             # the AD/DNS domain of an in-scope lab network
        if any(host == a or host.endswith("." + a) for a in self.allow):
            return "allow"
        return "unknown"

    def why(self, host):
        """Why a host got its verdict, when DNS or a conflict decided it."""
        host = host.lower().rstrip(".")
        if _ip_obj(host) is not None:
            names = self.conflict_ips().get(host)
            return f"out-of-scope {', '.join(sorted(names))} resolves to it" if names else ""
        ips = sorted(self.ips_of.get(host, ()))
        outs = [x for x in ips if self.listed(x) == "out"]
        if outs:
            return f"resolves to {', '.join(outs)}, out of scope by {self.entry_for(outs[0])}"
        ins = [x for x in ips if self.listed(x) == "in"]
        if ins and self.listed(host) is None:
            rest = [x for x in ips if x not in ins]
            if rest:
                return f"resolves to {', '.join(ins)} inside the scope, but also to {', '.join(rest)} outside it"
            return f"resolves to {', '.join(ins)} in {self.entry_for(ins[0])}"
        return ""

    def net_conflicts(self, net, excluded=()):
        return sorted(ip for ip in self.conflict_ips()
                      if _ip_obj(ip).version == net.version and _ip_obj(ip) in net
                      and not any(_ip_obj(ip) in x for x in excluded if x.version == net.version))

    def net_verdict(self, net, excluded=()):
        """For a whole network in a command (nmap 10.10.10.0/24). 'excluded' are the
        networks the command leaves out (nmap --exclude)."""
        if not self.defined:
            return "none"
        lo, hi = int(net[0]), int(net[-1])
        for e in self.exc:
            if e["kind"] == "net" and e["net"].version == net.version and net.overlaps(e["net"]) \
                    and not any(e["net"].subnet_of(x) for x in excluded if x.version == net.version):
                return "out"
            if e["kind"] == "range" and net.version == 4 and lo <= e["hi"] and hi >= e["lo"]:
                return "out"
        for e in self.inc:
            if (e["kind"] == "net" and e["net"].version == net.version and net.subnet_of(e["net"])) or \
                    (e["kind"] == "range" and net.version == 4 and e["lo"] <= lo and hi <= e["hi"]):
                return "conflict" if self.net_conflicts(net, excluded) else "in"
        return "unknown"

    def covers_subdomains(self, parent):
        """A FUZZ.<parent> style target is fine when a wildcard covers <parent>."""
        if any(e["kind"] == "wild" and (parent == e["value"] or parent.endswith("." + e["value"]))
               for e in self.inc):
            return True
        return parent in self.ips_of and self.verdict(parent) == "in"

    def out_under(self, parent):
        return [e["raw"] for e in self.exc
                if e["kind"] in ("host", "wild") and e["value"].endswith("." + parent)]

    def knows(self, name):
        return name in self.ips_of or any(
            self._hit(e, name, None) is not False for e in (*self.inc, *self.exc)
            if e["kind"] in ("host", "wild"))

    def lookup(self, names, timeout=2.0):
        """Resolve names this scope cannot judge yet, and learn the answers."""
        want = sorted({n for n in names if n and _ip_obj(n) is None and n not in self.ips_of})
        if not want or not self.has_ip_scope():
            return {}
        found = resolve_names(want, timeout)
        for n, ips in found.items():
            self.learn(n, ips)
        self.looked_up.update(found)
        return found

    def summary(self, n=4):
        def short(es):
            vals = [e["raw"] for e in es]
            return ", ".join(vals[:n]) + (f" (+{len(vals) - n})" if len(vals) > n else "")
        s = f"in: {short(self.inc) or '-'}"
        return s + (f"   out: {short(self.exc)}" if self.exc else "")

def resolve_names(names, timeout=3.0, limit=200):
    """{name: [ip, ...]} from the system resolver (/etc/hosts, then DNS), looked up
    in parallel. Names that take longer than 'timeout' in total are left out (and
    tried again later); names that do not resolve map to []."""
    import socket
    import threading
    res, lock, gate = {}, threading.Lock(), threading.Semaphore(24)
    def one(n):
        with gate:
            try:
                ips = sorted({i[4][0] for i in socket.getaddrinfo(n, None, proto=socket.IPPROTO_TCP)})
            except (OSError, UnicodeError, ValueError):
                ips = []
        with lock:
            res[n] = ips
    threads = [threading.Thread(target=one, args=(n,), daemon=True) for n in list(names)[:limit]]
    for t in threads:
        t.start()
    deadline = time.time() + timeout
    for t in threads:
        t.join(max(0.0, deadline - time.time()))
    with lock:
        return dict(res)

def scope_conflicts(scope):
    """(conflicts, notes): where the scope contradicts itself, directly or through
    DNS. Out of scope always wins; conflicts are what you should settle with the
    client or program."""
    conflicts, notes = [], []
    for e in scope.inc:
        for x in scope.exc:
            covered = False
            if e["kind"] in ("host", "wild") and x["kind"] in ("host", "wild") and not x.get("path"):
                covered = (x["kind"] == "host" and e["kind"] == "host" and e["value"] == x["value"]) or \
                    (x["kind"] == "wild" and (e["value"] == x["value"] or e["value"].endswith("." + x["value"])))
            elif e["kind"] == "net" and x["kind"] == "net" and e["net"].version == x["net"].version:
                covered = e["net"].subnet_of(x["net"])
            elif e["kind"] in ("net", "range") and x["kind"] in ("net", "range"):
                elo, ehi = (int(e["net"][0]), int(e["net"][-1])) if e["kind"] == "net" else (e["lo"], e["hi"])
                xlo, xhi = (int(x["net"][0]), int(x["net"][-1])) if x["kind"] == "net" else (x["lo"], x["hi"])
                covered = xlo <= elo and ehi <= xhi
            if covered:
                conflicts.append(f"{e['raw']} is listed in scope, but {x['raw']} is out of scope: "
                                 f"treated as out of scope.")
    for ip, names in sorted(scope.conflict_ips().items()):
        conflicts.append(f"{ip} is in scope through {scope.entry_for(ip)}, but out-of-scope "
                         f"{', '.join(sorted(names))} resolves to it. Ask before testing it; then list "
                         f"{ip} under In scope (or Out of scope).")
    ip_scope = scope.has_ip_scope(scope.inc)
    for name, ips in sorted(scope.ips_of.items()):
        if scope.listed(name) is None and scope.verdict(name) == "conflict":
            ins = sorted(x for x in ips if scope.listed(x) == "in")
            rest = sorted(x for x in ips if x not in ins)
            conflicts.append(f"{name} resolves to {', '.join(ins)} inside the scope, but also to "
                             f"{', '.join(rest)} outside it: requests may go either way. List the "
                             f"name or those addresses under In scope or Out of scope.")
        if scope.listed(name) != "in":
            continue
        outs = sorted(x for x in ips if scope.listed(x) == "out")
        if outs:
            conflicts.append(f"{name} is in scope, but resolves to {', '.join(outs)}, which is out of "
                             f"scope ({scope.entry_for(outs[0])}): commands on {name} are stopped.")
        elif ip_scope:
            elsewhere = sorted(x for x in ips if scope.listed(x) is None)
            if elsewhere:
                notes.append(f"{name} resolves to {', '.join(elsewhere)}, outside your IP scope: "
                             f"test it by name, not by IP.")
    return conflicts, notes

def resolved_into_scope(scope):
    """Names that are in scope only because they resolve into the in-scope IPs."""
    out = []
    for name, ips in sorted(scope.ips_of.items()):
        if scope.listed(name) is None and scope.verdict(name) == "in":
            ins = sorted(x for x in ips if scope.listed(x) == "in")
            out.append((name, ins, scope.entry_for(ins[0]) if ins else ""))
    return out

# --- which hosts does a command point at -----------------------------------------
WRAPPERS = ("sudo", "doas", "env", "time", "nohup", "timeout", "nice", "stdbuf", "command",
            "exec", "builtin", "noglob", "scope-ok", "proxychains", "proxychains4", "rlwrap")
WRAPPER_VALUE_OPTS = {"sudo": ("-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T"),
                      "doas": ("-u", "-C"), "timeout": ("-s", "-k"), "nice": ("-n",),
                      "stdbuf": ("-i", "-o", "-e"), "proxychains": ("-f",), "proxychains4": ("-f",)}
INTERPRETERS = ("python", "python2", "python3", "perl", "ruby", "node", "php", "bash", "sh",
                "zsh", "pwsh")

def _words(cmd):
    try:
        return shlex.split(cmd, comments=False)
    except ValueError:
        return cmd.split()

def prog_of(cmd):
    """The program a command line runs: 'sudo nmap ...' -> nmap, 'python3 x.py' -> x.
    Only the first command of a pipeline counts."""
    words = _words(re.split(r"\|\||&&|[|;&]", cmd or "", maxsplit=1)[0])
    i, last = 0, ""
    while i < len(words):
        w = words[i]
        base = os.path.basename(w)
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w):
            i += 1; continue
        if base in WRAPPERS:
            last, i = base, i + 1
            vals = WRAPPER_VALUE_OPTS.get(base, ())
            while i < len(words) and words[i].startswith("-"):
                i += 2 if words[i] in vals else 1
            if base == "timeout" and i < len(words) and re.match(r"^\d", words[i]):
                i += 1
            while base == "env" and i < len(words) and "=" in words[i]:
                i += 1
            continue
        if base in INTERPRETERS and i + 1 < len(words):
            j = i + 1
            while j < len(words) and words[j].startswith("-") and words[j] not in ("-m", "-c"):
                j += 1
            if j + 1 < len(words) and words[j] == "-m":
                return words[j + 1].lower()
            if j < len(words) and words[j] != "-c":
                return re.sub(r"\.(py|pl|rb|js|php|sh)$", "", os.path.basename(words[j]).lower())
            return base
        return re.sub(r"\.(py|pl|rb|sh)$", "", base.lower())
    return last

_VAR_REF = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")

def expand_vars(line, values):
    """Fill in $VAR / ${VAR} from 'values' (no command substitution, ever)."""
    def sub(m):
        v = values.get(m.group(1) or m.group(2))
        return v if v is not None else m.group(0)
    return _VAR_REF.sub(sub, line)

def project_env(d):
    st = load_state(d)
    return {"TARGET": st.get("target") or _env_value(d, "TARGET"),
            "VPN_IP": _env_value(d, "VPN_IP"), "ENG": str(d)}

_URL_IN = re.compile(r"\b[a-z][a-z0-9+.-]{1,15}://(?:[^\s/@'\"]*@)?(\[[0-9a-fA-F:.]+\]|[^\s/:'\"<>|;,()?#]+)"
                     r"(?::\d{1,5})?([/?#][^\s'\"<>|;]*)?", re.I)
_IP_IN = re.compile(r"(?<![\w.:/])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2})(?!\d)|-(\d{1,3}(?:\.\d{1,3}){3}|\d{1,3})(?![\d.]))?(?![\w.])")
_DOM_IN = re.compile(r"(?<![\w.\-/\\~$%{])((?:[a-z0-9_*](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62})(?![\w-]|\.[a-z0-9])", re.I)
_HEADER_ARG = re.compile(r"""(?:-H|--header)(?:\s+|=)(?:'[^']*'|"[^"]*"|\S+)|\bHost:\s*\S+""", re.I)

def _placeholder(host):
    first, _, rest = host.partition(".")
    if rest and (first in PLACEHOLDERS or "fuzz" in first):
        return rest, True
    return host, False

# Arguments that name hosts a scanner must skip (nmap/masscan --exclude, naabu -eh).
_EXCLUDE_ARG = re.compile(r"(?:--exclude(?:-hosts?|-ips?)?|-eh|-exclude-hosts)(?:\s+|=)(\S+)")
_EXCLUDE_FILE = re.compile(r"(?:--excludefile|--exclude-file|-ef)(?:\s+|=)(\S+)")

def hosts_in_command(cmd, cwd=None, scope=None):
    """The hosts a command line points at, as dicts {host, path, net, range,
    header, placeholder, excluded}. Hosts inside a request header (-H 'Host: x')
    are marked 'header' (they do not decide where traffic goes); hosts after
    --exclude are marked 'excluded'."""
    prog = prog_of(cmd)
    headers = [m.span() for m in _HEADER_ARG.finditer(cmd)]
    excl = [m.span(1) for m in _EXCLUDE_ARG.finditer(cmd)]
    out, seen = [], set()
    def add(pos, host, **kw):
        key = (host, kw.get("path", ""))
        if key in seen:
            return
        seen.add(key)
        e = {"host": host, "path": "", "net": None, "range": None, "placeholder": False,
             "header": any(a <= pos < b for a, b in headers),
             "excluded": any(a <= pos < b for a, b in excl)}
        e.update(kw)
        out.append(e)
    for m in _EXCLUDE_FILE.finditer(cmd):                 # nmap --excludefile list.txt
        f = Path(os.path.join(cwd or os.getcwd(), m.group(1)))
        for line in (_read(f).splitlines() if f.is_file() else []):
            a = parse_asset(line.split("#")[0].strip())
            if a and a["kind"] == "net":
                add(-1, a["value"], net=a["net"], excluded=True)
    buf = list(cmd)
    def blank(a, b):
        buf[a:b] = " " * (b - a)
    for m in _URL_IN.finditer(cmd):
        host = m.group(1).strip("[]").lower().rstrip(".")
        if "$" not in host and "{" not in host:
            host, ph = _placeholder(host)
            add(m.start(), host, path=m.group(2) or "", placeholder=ph)
        blank(*m.span())
    text = "".join(buf)
    for m in _IP_IN.finditer(text):
        ip, cidr, rng = m.groups()
        if _ip_obj(ip) is None:
            continue
        if cidr:
            try:
                add(m.start(), m.group(0), net=ipaddress.ip_network(f"{ip}/{cidr}", strict=False))
            except ValueError:
                pass
        elif rng:
            a = parse_asset(m.group(0))
            if a:
                add(m.start(), m.group(0), range=(a["lo"], a["hi"]))
        else:
            add(m.start(), ip)
        blank(*m.span())
    text = "".join(buf)
    for m in _DOM_IN.finditer(text):
        name = m.group(1).lower().rstrip(".")
        pos = m.start()
        if pos and text[pos - 1] == "@" and prog not in SSH_LIKE:
            continue                                   # an e-mail address, not a host
        if not (scope and scope.knows(name)):
            if not _plausible_tld(name.rsplit(".", 1)[-1]):
                continue
            if cwd and os.path.exists(os.path.join(cwd, name)):
                continue                               # a file in the current folder
        name, ph = _placeholder(name)
        add(pos, name, placeholder=ph)
    return out

# Commands that only work on local text and files; an IP in 'echo' or 'grep' is not
# traffic. A pipeline is judged per part: 'echo x | nc host 80' still checks nc.
LOCAL_CMDS = frozenset("""
    echo printf grep egrep fgrep rg cat less more head tail vi vim nvim nano emacs code subl
    gedit mousepad sed awk cut sort uniq wc ls ll la cd pwd cp mv rm mkdir rmdir touch chmod
    chown tee jq yq base64 xxd od hexdump file strings man which type history alias unalias
    export unset source column tr diff cmp find locate tree du df stat basename dirname
    realpath readlink date sleep true false clear reset exit pentrail md5sum sha1sum
    sha256sum gzip gunzip zip unzip tar 7z xclip xsel
""".split())

def guard_verdicts(scope, cmd, cwd=None, dns=True):
    """[(target, verdict, why)] for what a command points at, plus advice notes.
    Names the scope cannot judge yet are looked up in DNS first (when the scope
    has IPs or ranges), so a name inside an in-scope range is let through."""
    notes, hits = [], []
    for part in (p for p in re.split(r"\|\||&&|[|;&\n]", cmd) if p.strip()):
        if prog_of(part) not in LOCAL_CMDS:
            hits += hosts_in_command(part, cwd, scope)
    excluded = []
    for h in hits:
        if h["excluded"]:
            try:
                excluded.append(h["net"] if h["net"] is not None else ipaddress.ip_network(h["host"]))
            except ValueError:
                pass
    targets = [h for h in hits if not h["header"] and not h["excluded"]]
    if dns:
        scope.lookup([h["host"] for h in targets if h["net"] is None and not h["range"]
                      and not h["placeholder"] and scope.verdict(h["host"]) in ("unknown", "in")])
    res = []
    for h in targets:
        if h["net"] is not None or h["range"]:
            nets = [h["net"]] if h["net"] is not None else list(ipaddress.summarize_address_range(
                ipaddress.ip_address(h["range"][0]), ipaddress.ip_address(h["range"][1])))
            vs = {scope.net_verdict(n, excluded) for n in nets}
            v = next((x for x in ("out", "unknown", "conflict") if x in vs), "in" if "in" in vs else "none")
            conf = sorted({ip for n in nets for ip in scope.net_conflicts(n, excluded)})
            why = ""
            if v == "conflict":
                why = (f"contains {', '.join(conf)}, where out-of-scope "
                       f"{', '.join(sorted({x for ip in conf for x in scope.conflict_ips()[ip]}))} resolves"
                       f" - leave it out: --exclude {','.join(conf)}")
            res.append((h["host"], v, why))
            continue
        v = scope.verdict(h["host"], h["path"])
        if h["placeholder"]:
            if v != "out" and scope.covers_subdomains(h["host"]):
                v = "in"
            outs = scope.out_under(h["host"])
            if outs:
                notes.append(f"{', '.join(outs)} is out of scope: keep it out of your wordlist")
            res.append((f"FUZZ.{h['host']}", v, ""))
            continue
        res.append((h["host"], v, scope.why(h["host"])))
    return res, notes

def _save_lookups(d, st, scope):
    """Keep DNS answers the guard fetched, so the next check does not ask again.
    They go into a fresh copy of the state: 'st' may have been read a while ago."""
    if scope.looked_up:
        with locked(d):
            fresh = load_state(d)
            for n, ips in scope.looked_up.items():
                fresh["dns"][n] = st["dns"][n] = {"ips": ips, "ts": _now()}
            save_state(d, fresh)

GUARD_TEXT = {"strict": "stops commands aimed outside the scope",
              "warn": "reports commands aimed outside the scope, does not stop them",
              "off": "does not check commands"}

def _live_capture():
    """The marker of the capture this shell runs in, if any."""
    if not os.environ.get("PENTRAIL_CAPTURE"):
        return None
    m = _read_marker()
    return m if m and process_alive(m.get("pid")) else None

def guard_mode():
    """The scope guard in effect: the running capture's own mode ('capture --warn',
    or 'scope guard' typed inside it), else the setting (config scope_guard)."""
    m = _live_capture()
    if m and m.get("guard") in GUARD_MODES:
        return m["guard"]
    mode = CFG.get("scope_guard", "strict")
    return mode if mode in GUARD_MODES else "strict"

def scope_gate(d, st, line, values=None, cwd=None, by=None):
    """Apply the scope guard to a command line. Returns (allowed, message lines).
    Used by the capture shell before each command and by 'shot' before it runs one.
    Blocks and overrides go to the logbook, so you have the trail if asked; 'by'
    is who runs it (see actor())."""
    if st.get("halted"):                  # the kill switch: nothing touches a target while halted
        h = st["halted"]
        log_event("panic", f"blocked while halted: {line.strip()}", d, by)
        return False, [f"BLOCKED: pentrail is halted (panic by {h.get('by', 'you')} at {h.get('at', '')[:16]}"
                       + (f": {h['reason']}" if h.get("reason") else "") + ").",
                       "  clear it to run again: pentrail panic --clear"]
    scope = Scope(d, st)
    mode = guard_mode()
    if not scope.defined or mode == "off":
        return True, []
    stripped = line.strip()
    override = stripped == "scope-ok" or stripped.startswith("scope-ok ") or \
        os.environ.get("PENTRAIL_SCOPE_OK") == "1"
    env = project_env(d)
    env.update(os.environ)
    env.update(values or {})
    expanded = expand_vars(stripped, env)
    res, notes = guard_verdicts(scope, expanded, cwd)
    _save_lookups(d, st, scope)
    msgs = [f"note: {n}" for n in notes]
    msgs += [f"{t}: {why}" for t, v, why in res if why and v == "in"]
    bad = [(t, v, why) for t, v, why in res if v in ("out", "unknown", "conflict")]
    if not bad:
        return True, msgs
    what = ", ".join(f"{t} ({VERDICT_TEXT[v]}{': ' + why if why else ''})" for t, v, why in bad)
    who = actor(by)
    if override and who:                  # an AI assistant or a script never overrides the scope
        log_event("scope", f"refused override: {expanded}  [{what}]", d, by)
        return False, msgs + [f"BLOCKED: {what}. Not run: scope overrides are for you, not for {who}.",
                              f"  scope -> {scope.summary()}"]
    if override:
        log_event("scope", f"override: {expanded}  [{what}]", d, by)
        return True, msgs + [f"scope override for {what}: logged"]
    if mode == "warn":                    # informative: say it, log it, let it run
        log_event("scope", f"warned: {expanded}  [{what}]", d, by)
        return True, msgs + [f"out of scope (guard warn, running it): {what}. Logged."]
    log_event("scope", f"blocked: {expanded}  [{what}]", d, by)
    hint = ("  a conflict: ask the client or program, then list the IP under In scope or Out of scope"
            if any(v == "conflict" for _, v, _ in bad) else
            "  belongs in scope?  pentrail scope add <host>")
    return False, msgs + [f"BLOCKED: {what}. Not run.", f"  scope -> {scope.summary()}",
                          hint + "     run once anyway:  scope-ok <command>"]

def scope_append(d, which, values):
    """Add assets under '## In scope' or '## Out of scope' in scope.md. Returns
    the ones that were new."""
    ensure_docs(d)
    f = d / SCOPE_DOC
    lines = f.read_text().splitlines()
    inc, exc = read_scope(d)
    have = {(e["value"], e.get("path", "")) for e in (inc if which == "in" else exc)}
    head = re.compile(r"#{1,6}\s*%s[\s_-]*(?:of[\s_-]*)?scope\b" % which, re.I)
    idx = next((i for i, l in enumerate(lines) if head.match(l.strip())), None)
    if idx is None:
        lines += ["", "## In scope" if which == "in" else "## Out of scope"]
        idx = len(lines) - 1
    end = idx + 1
    while end < len(lines) and not lines[end].lstrip().startswith("#"):
        end += 1
    while end > idx + 1 and not lines[end - 1].strip():
        end -= 1
    added = []
    for v in values:
        a = parse_asset(v)
        if a and (a["value"], a.get("path", "")) not in have:
            have.add((a["value"], a.get("path", "")))
            added.append(v)
    lines[end:end] = [f"- {v}" for v in added]
    f.write_text("\n".join(lines) + "\n")
    return added

VERDICT_TEXT = {"in": "in scope", "out": "OUT of scope", "unknown": "not in scope",
                "conflict": "CONFLICT", "self": "your own machine",
                "allow": "tooling host (never a target)", "none": "no scope set"}
# 'scope check' answers with its exit code too, for scripts and AI assistants
CHECK_STATUS = {0: "in", 3: "out", 2: "no-host", 4: "no-scope"}

def resolve_all(d, st, scope=None, timeout=5.0):
    """Look up every name pentrail knows (found names, hostnames in the scope, host
    entries) and store the answers. Hosts get the names that point at them as
    aliases. Returns {name: [ips]}."""
    scope = scope or Scope(d, st)
    names = {n["name"] for n in st["names"]} | set(st["dns"]) | \
        {e["value"] for e in scope.inc + scope.exc if e["kind"] == "host"} | \
        {h["ip"] for h in st["hosts"] if _ip_obj(h["ip"]) is None}
    found = resolve_names(sorted(names), timeout, limit=1000)
    for n, ips in found.items():
        st["dns"][n] = {"ips": ips, "ts": _now()}
        scope.learn(n, ips)
        for ip in ips:
            h = _find_host(st, ip)
            if h and n != h["ip"] and n not in h["aliases"]:
                h["aliases"].append(n)
    return found

@with_lock
def cmd_scope(args):
    d = require_engagement()
    st = load_state(d)
    act, rest = (args.action or "show").lower(), list(args.rest or [])
    as_json = getattr(args, "json", False)
    while act == "check" and rest and "--json" in (rest[0], rest[-1]):   # check --json <x> / <x> --json
        rest.pop(0 if rest[0] == "--json" else -1)
        as_json = True
    if rest and rest[0] == "--":
        rest = rest[1:]
    if act != "check" and "--json" in rest:
        as_json = True
    if as_json and act != "check":
        die("--json goes with 'pentrail scope check'")
    if act in ("add", "in", "out", "exclude"):
        which = "out" if act in ("out", "exclude") else "in"
        if not rest or rest[0] in ("-h", "--help"):
            die(f"Usage: pentrail scope {act} <ip|range|domain|*.domain|url> [...]")
        bad = [v for v in rest if not parse_asset(v)]
        if bad:
            die(f"Not an IP, range, domain or URL: {', '.join(bad)}")
        added = scope_append(d, which, rest)
        if added:
            log_event("scope", f"{'in' if which == 'in' else 'out of'} scope: {', '.join(added)}")
            ok(f"{'In' if which == 'in' else 'Out of'} scope: {', '.join(added)}  ({SCOPE_DOC})")
            scope = Scope(d, st)                 # where do the new names point?
            names = [a["value"] for a in map(parse_asset, added) if a["kind"] == "host"]
            for nm, ips in resolve_names(names, timeout=3.0).items() if scope.has_ip_scope() else ():
                st["dns"][nm] = {"ips": ips, "ts": _now()}
                scope.learn(nm, ips)
            save_state(d, st)                    # refresh the resolved/conflict blocks
            for c in scope_conflicts(scope)[0]:
                warn(c)
        else:
            info("Already listed.")
        return
    if act == "check":
        if not rest or rest[0] in ("-h", "--help"):
            die("Usage: pentrail scope check [--json] <host|url|command ...>")
        line = " ".join(rest)
        scope = Scope(d, st)
        res, notes = guard_verdicts(scope, line, os.getcwd())
        _save_lookups(d, st, scope)
        # 0 all in scope (or your machine / a tooling host), 3 anything the guard would
        # stop, 2 no host in it, 4 no scope set
        code = 4 if not scope.defined else 2 if not res else \
            3 if any(v in ("out", "unknown", "conflict") for _, v, _ in res) else 0
        if as_json:
            print(json.dumps({"input": line, "status": CHECK_STATUS[code], "exit": code,
                              "guard": guard_mode(),
                              "targets": [{"target": t, "verdict": v, "text": VERDICT_TEXT[v], "why": why}
                                          for t, v, why in res],
                              "notes": notes}, indent=2))
        elif code == 4:
            info(f"No scope set yet ({SCOPE_DOC}): nothing is blocked.")
        else:
            if not res:
                info("No host, IP or URL found in that.")
            for t, v, why in res:
                col = {"in": G, "out": R, "unknown": Y, "conflict": R}.get(v, DIM)
                icon = {"in": SYM["ok"], "out": SYM["err"], "unknown": SYM["err"], "conflict": SYM["warn"]}.get(v, SYM["info"])
                print(f"  {col}{icon} {VERDICT_TEXT[v]:<16}{N} {t}" + (f"  {DIM}{why}{N}" if why else ""))
            for n in notes:
                print(f"  {DIM}note: {n}{N}")
            if res:
                print(f"  {DIM}{'cleared: the guard lets this through' if code == 0 else 'not cleared: the guard stops this (exit 3)'}{N}")
        if code:
            sys.exit(code)
        return
    if act == "resolve":
        scope = Scope(d, st)
        if not scope.defined:
            info(f"No scope set yet ({SCOPE_DOC})."); return
        found = resolve_all(d, st, scope)
        save_state(d, st)
        for n, ips in sorted(found.items()):
            v = scope.verdict(n)
            col = {"in": G, "out": R, "unknown": Y, "conflict": R}.get(v, DIM)
            print(f"  {col}{VERDICT_TEXT[v]:<16}{N} {n:<36} {', '.join(ips) or DIM + 'no answer' + N}")
        info(f"{len(found)} name(s) looked up; answers kept in state.json, see {SCOPE_DOC}")
        _print_conflicts(scope)
        return
    if act == "guard":
        live = _live_capture()
        if not rest:
            info(f"Scope guard: {guard_mode()} - {GUARD_TEXT[guard_mode()]}"
                 + (" (this capture)" if live and live.get("guard") else ""))
            print(f"    setting: {CFG.get('scope_guard', 'strict')}   modes: strict | warn | off")
            return
        mode = rest[0].lower()
        if mode not in GUARD_MODES:
            die("Usage: pentrail scope guard strict|warn|off")
        if live:                              # inside a capture: this capture only, right away
            live["guard"] = mode
            _write_marker(live)
            log_event("scope", f"guard -> {mode} (capture {live.get('label')})")
            ok(f"Scope guard for this capture: {mode} - {GUARD_TEXT[mode]}")
            print(f"    {DIM}the setting stays {CFG.get('scope_guard', 'strict')} "
                  f"('pentrail config scope_guard {mode}' to keep it){N}")
        else:
            set_config("scope_guard", mode)
            log_event("scope", f"guard -> {mode}")
            ok(f"Scope guard: {mode} - {GUARD_TEXT[mode]}  (setting, used by every capture)")
        return
    if act != "show":
        die("Usage: pentrail scope [add|out|check|resolve|guard] ...")
    scope = Scope(d, st)
    live = _live_capture()
    print(f"{B}Scope{N} ({SCOPE_DOC})   guard: {guard_mode()}"
          + (" (this capture)" if live and live.get("guard") else ""))
    if not scope.defined:
        info("No scope set yet: nothing is blocked and everything parsed is logged.")
        print(f"    add assets with 'pentrail scope add <ip|range|domain|*.domain|url>' "
              f"or edit {SCOPE_DOC}")
        return
    for e in scope.inc:
        print(f"  {G}in {N}  {e['raw']}")
    for e in scope.exc:
        print(f"  {R}out{N}  {e['raw']}")
    res = resolved_into_scope(scope)
    if res:
        print(f"\n{B}Resolved into the scope{N} ({len(res)})")
        for name, ips, entry in res[:15]:
            print(f"  {G}in {N}  {name:<36} {DIM}-> {', '.join(ips)} ({entry}){N}")
        if len(res) > 15:
            print(f"  {DIM}... {len(res) - 15} more in {SCOPE_DOC}{N}")
    _print_conflicts(scope)

def _print_conflicts(scope):
    conflicts, notes = scope_conflicts(scope)
    if conflicts:
        print(f"\n{R}Conflicts{N} ({len(conflicts)}) - out of scope wins until you settle them:")
        for c in conflicts:
            print(f"  {R}!{N} {c}")
    if notes:
        print(f"\n{DIM}Notes:{N}")
        for x in notes[:10]:
            print(f"  {DIM}- {x}{N}")

# ----------------------------------------------------------------------------- project: new / use / resume / list
def _target_of(a):
    """The concrete host an asset gives you to work on (None for ranges)."""
    if a["kind"] == "host":
        return a["value"]
    if a["kind"] == "wild":
        return a["value"]
    if a["kind"] == "net" and a["net"].num_addresses == 1:
        return str(a["net"].network_address)
    return None

def cmd_new(args):
    name = args.name
    if name in (".", "..") or not re.match(r"^[A-Za-z0-9._-]+$", name):
        die("Name may only contain letters, digits and . _ - (and not '.' or '..')")
    if args.ai and args.no_ai:
        die("--ai or --no-ai, not both")
    assets = []
    for t in args.targets or []:
        a = parse_asset(t)
        if not a:
            die(f"Not an IP, range, domain or URL: {t}")
        assets.append((t, a))
    d = Path(CFG["base_dir"]) / name
    existed = (d / SCOPE_DOC).exists()
    if d.is_dir():
        info(f"Folder exists, reusing: {d}")
    d.mkdir(parents=True, exist_ok=True)
    set_current(d)

    # Scaffold everything to disk BEFORE touching the VPN, so a VPN that cannot come
    # up never leaves a half-made project. The tunnel IP goes into .env afterwards.
    with locked(d):
        ensure_layout(d, [t for t, _ in assets])
        if existed and assets:
            scope_append(d, "in", [t for t, _ in assets])
        st = load_state(d)
        target = next((x for x in (_target_of(a) for _, a in assets) if x), None) or st.get("target", "")
        if target and not _find_host(st, target):
            st["hosts"].append(host_entry(target, name if _ip_obj(target) else ""))
        st["target"] = target
        save_state(d, st)
        write_env(d, target, None)
    log_event("new", f"session started - target {target or '?'}"
              + (f", scope: {', '.join(t for t, _ in assets)}" if assets else ""))

    # A VPN and /etc/hosts names belong to lab boxes, which you give as IPs. Domains only
    # (bug bounty, a web app) need neither, so pentrail does not ask. --vpn: no question.
    ips = [t for t, a in assets if a["kind"] in ("net", "range")]
    tty = sys.stdin.isatty() and sys.stdout.isatty()     # a question nobody sees would wait forever
    vip = ""
    if args.no_vpn:
        info("VPN skipped (--no-vpn).")
    elif vpn_running():
        vip = tun_ip()
    elif not (ips or args.vpn):
        info("No IP in the targets, so no VPN" + (" (domains only: bug bounty work needs none)" if assets else "")
             + ". 'pentrail up' when you do need one.")
    elif not vpn_configured():
        warn(f"No .ovpn found in {CFG['vpn_dir']}, so no VPN was started. "
             "'pentrail up <file.ovpn>' when you need one.")
    elif args.vpn or (tty and confirm_yes(f"Start the VPN for {', '.join(ips[:3])}?")):
        if not vpn_up():
            warn("VPN not connected - see above, or use 'pentrail check' and 'pentrail restart'")
        vip = tun_ip()
    else:
        info("VPN not started" + ("" if tty else " (no terminal to ask in; --vpn starts it)")
             + ". 'pentrail up' when you need it.")
    if vip:
        write_env(d, target, vip)
    if tty and target and _ip_obj(target) and target in ips:
        names = ask_text(f"Hostname(s) for {target} in /etc/hosts, e.g. {name.lower()}.htb (Enter: none):")
        if names:
            hostfile_add(target, names.replace(",", " ").split())
    if target and vip and _ip_obj(target):
        ok(f"Target {target} reachable") if ping(target, count=2, wait=2) else \
            warn(f"Target {target} not responding to ping (yet) - 'pentrail check' for diagnosis")
    print()
    ok(f"Project ready: {d}")
    print(f"    {DIM}0-scope/scope.md  1-enum/enum.md  2-foothold/  3-privesc/  4-lateral/  "
          f"5-report/report.md{N}")
    if not assets:
        print(f"    {Y}no scope yet{N}: pentrail scope add <ip|range|domain|*.domain>")
    print(f'    cd "{d}" && source .env      then: pentrail capture recon')
    if args.ai or (cfg_on("ai_auto") and not args.no_ai):      # PeTe, the AI layer
        print()
        src = ai_source()
        if src:
            ai_installed_msg(d.resolve(), ai_install(d, src))
        else:
            warn("PeTe was not installed. " + AI_MISSING)

def resolve_project(name):
    """A project by name under base_dir, or a path to a project folder."""
    p = Path(os.path.expanduser(name))
    if p.is_dir() and ((p / "state.json").exists() or (p / "logbook.md").exists()):
        return p
    d = Path(CFG["base_dir"]) / name
    return d if d.is_dir() else None

def _projects():
    base = Path(CFG["base_dir"])
    if not base.is_dir():
        return []
    return sorted(d for d in base.iterdir()
                  if (d / "state.json").exists() or (d / "logbook.md").exists())

def latest_project():
    def mtime(d):
        f = d / "logbook.md"
        return f.stat().st_mtime if f.exists() else d.stat().st_mtime
    return max(_projects(), key=mtime, default=None)

def project_summary(d, loglines=6):
    """The project card: where you are, what was found, and what is next."""
    st = load_state(d)
    sc = Scope(d, st)
    owned = sum(1 for h in st["hosts"] if h["owned"])
    openp = [p for p in st["vectors"] if p["status"] in ("open", "working")]
    nports = sum(len(h["ports"]) for h in st["hosts"])
    dot = f" {DIM}{SYM['dot']}{N} "
    def lab(s):
        return f"{DIM}{s:<6}{N}"
    vpn = f"{G}up{N}" if vpn_running() else f"{DIM}down{N}"
    rows = []
    halt = st.get("halted")
    if halt:                                   # the kill switch is on: say so before anything else
        h = halt if isinstance(halt, dict) else {}
        at, why = (h.get("at") or "")[11:16], mask_secrets(h.get("reason") or "", st)
        rows.append(f"{R}{BOLD}HALTED{N}" + (f" since {at}" if at else "") + f" by {h.get('by') or 'you'}"
                    + (f"{dot}{why}" if why else "") + f"{dot}{DIM}pentrail panic --clear{N}")
    rows += [f"{lab('target')}  {st.get('target') or '-':<17} {lab('phase')}  {st.get('phase') or '-':<9} {DIM}VPN{N} {vpn}",
             f"{lab('scope')}  " + (f"{sc.summary()}{dot}{DIM}guard{N} {guard_mode()}" if sc.defined
                                    else f"{Y}not set{N}  {DIM}pentrail scope add <host>{N}")]
    rules = dict(RULE_DEFAULTS, **(pete_rules(d) or {}))      # the gates, in the words of 'pentrail gate'
    ex = "off" if rules.get("exploitation") == "deny" else rules.get("exploitation", "off")
    asks = [r for r in GATE_RAISABLE if r != "exploitation" and rules.get(r) == "ask"]
    allows = [r for r in GATE_RAISABLE if r != "exploitation" and rules.get(r) == "allow"]
    rows.append(f"{lab('gates')}  exploitation " + (f"{DIM}off{N}" if ex == "off" else f"{Y}{ex}{N}")
                + (f"{dot}{len(asks)} on ask" if asks else "") + (f"{dot}{Y}allow:{N} {', '.join(allows)}" if allows else ""))
    now = running_now(d)
    if now:
        r = now[0]
        since = (r.get("since") or "")[11:16]
        rows.append(f"{lab('now')}  {Y}{mask_secrets(r.get('label') or r.get('prog') or 'a command', st)}{N}"
                    f"{dot}{_who(r)}" + (f"{dot}since {since}" if since else "")
                    + (f"{dot}+{len(now) - 1} more  {DIM}pentrail trace{N}" if len(now) > 1 else ""))
    else:
        rows.append(f"{lab('now')}  {DIM}nothing running{N}")
    if st.get("facts", {}).get("domain"):
        rows.append(f"{lab('domain')}  {st['facts']['domain']}")
    if st.get("focus"):
        rows.append(f"{lab('focus')}  {Y}{st['focus']}{N}")
    rows.append(f"{lab('found')}  {len(st['hosts'])} host(s), {owned} owned{dot}{nports} port(s){dot}"
                f"{len(st['web'])} web path(s){dot}{len(st['names'])} name(s)")
    rows.append(f"{lab('leads')}  {len(openp)} open of {len(st['vectors'])}{dot}{len(list_findings(d))} finding(s)"
                + (f"{dot}{len(_norm_creds(st))} credential(s)" if st.get("creds") else ""))
    extra = [f"{M}{SYM['shot']}{N} auto-shot on"] if cfg_on("auto_shot") else []
    if (d / ".claude" / "pentrail-ai.json").exists():
        extra.append(f"{M}PeTe{N} on")
    if extra:
        rows.append(f"{lab('extras')}  " + dot.join(extra))
    box(d.name + (f" {DIM}(PENTRAIL_PROJECT){N}" if os.environ.get("PENTRAIL_PROJECT") else ""), rows)
    for p in [p for p in st["vectors"] if p["status"] == "working"][:5]:
        print(f"  {C}working{N} #{p['id']} {p['desc']}")
    facts = {k: v for k, v in st.get("facts", {}).items() if k != "domain"}
    if facts:
        print(f"  {DIM}facts{N}   " + ", ".join(f"{k}={v}" for k, v in facts.items()))
    lines = [l for l in _read(d / "logbook.md").splitlines() if l.startswith("- ")]
    if lines and loglines:
        print(f"  {DIM}last activity{N}")
        for l in lines[-loglines:]:
            print(f"    {log_for_tty(l)}")

def cmd_use(args):
    d = resolve_project(args.name)
    if not d:
        die(f"No project '{args.name}' in {CFG['base_dir']} - run 'pentrail new {args.name}'")
    set_current(d)
    with locked(d):
        ensure_layout(d)
        st = load_state(d)
        save_state(d, st)
    ok(f"Active project: {d.name} (target: {st.get('target') or '-'})")
    print(f'    cd "{d}" && source .env')

def cmd_resume(args):
    if args.name:
        d = resolve_project(args.name)
        if not d:
            die(f"No project '{args.name}' (see 'pentrail list')")
    else:
        d = current_dir() or latest_project()
        if not d:
            die("No project to resume. Start one with 'pentrail new <name>'.")
    set_current(d)
    with locked(d):
        ensure_layout(d)
        save_state(d, load_state(d))
    ok(f"Resumed {d.name}")
    log_event("resume", "session resumed")
    if vpn_running():
        ok(f"VPN already up ({iface()}: {tun_ip()})")
    elif vpn_configured():
        info("Reconnecting VPN ...")
        vpn_up()
    print()
    project_summary(d)
    print(f'\n    cd "{d}" && source .env')

def cmd_list(args):
    cur = current_dir()
    projs = _projects()
    if not projs:
        info("No projects yet - 'pentrail new <name>'"); return
    for d in projs:
        st = load_state(d)
        mark = f"{G}*{N}" if cur and d == cur else " "
        owned = sum(1 for h in st["hosts"] if h["owned"])
        openp = sum(1 for p in st["vectors"] if p["status"] in ("open", "working"))
        print(f" {mark} {d.name:<18} target {st.get('target') or '-':<15} {st.get('phase', ''):<9}"
              f"{len(st['hosts'])} host(s), {owned} owned, {openp} open vector(s), "
              f"{len(list_findings(d))} finding(s)")

@with_lock
def cmd_phase(args):
    d = require_engagement()
    st = load_state(d)
    if not args.name:
        for p in PHASES:
            mark = f"{G}>{N}" if p == st.get("phase") else " "
            print(f" {mark} {p:<9} {PHASE_DIRS[p]}/{DOC_FILES.get(p, '')}")
        print(f"\n{DIM}Set it with 'pentrail phase <name>'; 'pentrail capture <phase>' sets it too.{N}")
        return
    p = phase_of(args.name)
    if not p:
        die(f"Unknown phase '{args.name}'. Phases: {', '.join(PHASES)}")
    st["phase"] = p
    save_state(d, st)
    log_event("phase", p)
    ok(f"Phase: {p}  (captures and shots now go to {PHASE_DIRS[p]}/)")

@with_lock
def cmd_docs(args):
    d = require_engagement()
    ensure_layout(d)
    st = load_state(d)
    sync_docs(d, st)
    print(f"{B}Working docs{N} ({d.name}) - auto blocks refreshed, your own text untouched")
    for p in PHASES:
        f = phase_dir(d, p) / DOC_FILES[p]
        print(f"  {p:<9} {rel(d, f)}")
    fs = list_findings(d)
    print(f"  findings  5-report/findings/ ({len(fs)})")
    print(f"  notes     {NOTES_DOC} ({len(st['notes'])})")
    print(f"  logbook   logbook.md")

# ----------------------------------------------------------------------------- hosts & lateral movement
def _find_host(st, key):
    k = (key or "").lower()
    return next((h for h in st["hosts"] if h["ip"].lower() == k or (h.get("name") or "").lower() == k
                 or k in [a.lower() for a in h.get("aliases", [])]), None)

def _keys(h):
    return {h["ip"], *h.get("aliases", [])}

def _canon(st, addr):
    """The tracked host an address or name belongs to (its 'ip'), else the address."""
    h = _find_host(st, addr) if addr else None
    return h["ip"] if h else addr

def _ensure_host(st, addr, name=""):
    h = _find_host(st, addr)
    if not h:
        h = host_entry(addr, name)
        st["hosts"].append(h)
    elif name and not h.get("name"):
        h["name"] = name
    return h

@with_lock
def cmd_target(args):
    d = require_engagement()
    st = load_state(d)
    h = _find_host(st, args.ip)
    if h:
        ip = h["ip"]
    else:
        a = parse_asset(args.ip)
        ip = _target_of(a) if a and a["kind"] in ("net", "host") else None
        if not ip:
            die(f"Give an IP or hostname, or the name of a known host (see 'pentrail hosts'). Unknown: {args.ip}")
        st["hosts"].append(host_entry(ip, args.name or ""))
        v = Scope(d, st).verdict(ip)
        if v in ("out", "unknown"):
            warn(f"{ip} is {VERDICT_TEXT[v]} - 'pentrail scope add {ip}' if it should be")
    st["target"] = ip
    save_state(d, st)
    write_env(d, ip)
    log_event("target", f"active box -> {ip}")
    ok(f"Active box: {ip}  (re-run 'source .env' in open shells)")

def _ports_short(h, n=6):
    ps = [f"{p['port']}/{p['service'] or '?'}" for p in sorted(h["ports"], key=lambda p: p["port"])]
    return " ".join(ps[:n]) + (f" +{len(ps) - n}" if len(ps) > n else "")

def show_host(d, st, h):
    flag = f"{G}OWNED{N}" if h["owned"] else f"{DIM}not owned{N}"
    print(f"{B}{h['ip']}{N} {h.get('name', '')} {h.get('os', '')} [{flag}]")
    names = sorted(set(h.get("aliases", [])) | {n["name"] for n in st["names"] if n.get("ip") == h["ip"]})
    if names:
        print(f"  names: {', '.join(names)}")
    if h["ports"]:
        print(f"\n  {B}Ports{N}")
        for p in sorted(h["ports"], key=lambda p: p["port"]):
            print(f"    {G}{p['port']:>5}/{p['proto']}{N} {p['service']:<14} {p.get('version', '')}"
                  f"  {DIM}{src_str(st, p.get('by'))}{N}")
    web = [w for w in st["web"] if w["host"] in _keys(h)]
    if web:
        print(f"\n  {B}Web{N} ({len(web)})")
        for w in web[:40]:
            print(f"    {w.get('status') or '   '} {w['url']}  {DIM}{w.get('note', '')}{N}")
        if len(web) > 40:
            print(f"    {DIM}... {len(web) - 40} more in 1-enum/enum.md{N}")
    vs = [v for v in st["vectors"] if v.get("host") in _keys(h)]
    if vs:
        print(f"\n  {B}Leads{N}")
        for v in vs:
            print(f"    #{v['id']:<3} {STATUS_COL.get(v['status'], '')}{v['status']:<8}{N} [{v.get('type')}] {v['desc']}")
    L = _note_links(d, st)
    ns = [n for n in st["notes"] if n.get("host") == h["ip"] or h["ip"] in _mentions(n, L)]
    if ns:
        print(f"\n  {B}Notes{N}")
        for n in ns:
            print(f"    N{n['id']:<3} {DIM}{n['ts'][5:16]}{N} {n['text']}"
                  + (f" {DIM}(on {n.get('host') or 'project'}){N}" if n.get("host") != h["ip"] else ""))

def cmd_hosts(args):
    d = require_engagement()
    st = load_state(d)
    if getattr(args, "json", False):
        hs = st["hosts"]
        if getattr(args, "ip", None):
            h = _find_host(st, args.ip)
            if not h:
                die(f"Unknown host {args.ip} (see 'pentrail hosts')")
            hs = [h]
        print(json.dumps({"project": d.name, "active_box": st.get("target", ""),
                          "hosts": [host_json(st, h) for h in hs]}, indent=2))
        return
    if getattr(args, "ip", None):
        h = _find_host(st, args.ip)
        if not h:
            die(f"Unknown host {args.ip} (see 'pentrail hosts')")
        return show_host(d, st, h)
    if not st["hosts"]:
        info("No hosts yet - captures add them, or 'pentrail host add <ip> [name]'"); return
    for h in st["hosts"]:
        flag = f"{G}OWNED{N}" if h["owned"] else f"{DIM}-{N}"
        tgt = f"  {C}<- target{N}" if h["ip"] == st.get("target") else ""
        print(f"  {h['ip']:<16} {h.get('name', ''):<14} {h.get('os', '')[:10]:<10} [{flag}] "
              f"{_ports_short(h)}{tgt}")
    pivots = [l for l in _read(d / "logbook.md").splitlines() if "`pivot" in l]
    if pivots:
        print(f"\n{B}Lateral movement{N}:")
        for l in pivots:
            m = re.search(r"`pivot\s*`\s*(.*)$", l)
            print(f"  {l[2:21]}  {m.group(1) if m else ''}")
    print(f"\n{DIM}Details of one host: pentrail hosts <ip|name>{N}")

@with_lock
def cmd_host(args):
    d = require_engagement()
    st = load_state(d)
    action = args.action
    if action not in ("add", "own", "rm", "del", "remove"):
        args.ip = action
        return cmd_hosts(args)
    if action == "add":
        if not args.ip:
            die("Usage: pentrail host add <ip> [name] [os]")
        if _find_host(st, args.ip):
            info(f"Host {args.ip} already tracked")
        else:
            st["hosts"].append(host_entry(args.ip, args.name or "", args.os or ""))
            log_event("host", f"added {args.ip} {args.name or ''}".strip())
            ok(f"Host {args.ip} added")
    elif action == "own":
        if not args.ip:
            die("Usage: pentrail host own <ip>")
        h = _ensure_host(st, args.ip, args.name or "")
        h["owned"] = True
        log_event("own", f"foothold / compromised {h['ip']} {h.get('name', '')}".strip())
        ok(f"Marked {h['ip']} as owned")
        if st.get("phase") in ("scope", "enum"):
            print(f"    {DIM}next phase? pentrail phase foothold  (or privesc){N}")
    else:
        h = _find_host(st, args.ip) if args.ip else None
        if not h:
            die("Usage: pentrail host rm <ip|name>")
        st["hosts"] = [x for x in st["hosts"] if x is not h]
        log_event("host", f"removed {h['ip']} {h.get('name', '')}".strip())
        ok(f"Removed host {h['ip']}")
    save_state(d, st)

@with_lock
def cmd_pivot(args):
    d = require_engagement()
    st = load_state(d)
    if not _find_host(st, args.dst):
        st["hosts"].append(host_entry(args.dst))
        ok(f"New host {args.dst} added")
    log_event("pivot", f"{args.src} -> {args.dst}" + (f" ({args.via})" if args.via else ""))
    save_state(d, st)
    ok(f"Lateral movement logged: {args.src} -> {args.dst}")

def cmd_names(args):
    d = require_engagement()
    st = load_state(d)
    names = sorted(st["names"], key=lambda n: n["name"])
    if args.plain:
        for n in names:
            print(n["name"])
        return
    if not names:
        info("No hostnames or subdomains yet; captures add the ones they see in scope."); return
    for n in names:
        print(f"  {n['name']:<40} {n.get('ip') or '':<16} {DIM}{src_str(st, n.get('by'))}{N}")
    print(f"\n{B}{len(names)} name(s){N}. One per line for other tools: pentrail names --plain")

# ----------------------------------------------------------------------------- attack vectors (leads)
VALID_STATUS = ("open", "working", "dead", "done")
STATUS_COL = {"open": Y, "working": C, "dead": DIM, "done": G}
STATUS_ORDER = {"working": 0, "open": 1, "done": 2, "dead": 3}

def _next_pid(st):
    return max((p["id"] for p in st["vectors"]), default=0) + 1

# Suggested vector types; any string is allowed, these are just the common ones.
PATH_TYPES = ["web", "sqli", "lfi", "rfi", "rce", "upload", "xxe", "ssrf", "deserial",
              "cred", "default-cred", "brute", "smb", "snmp", "nfs", "ftp",
              "kernel", "privesc", "suid", "sudo", "cron", "lateral", "misc"]

def add_vector(d, st, desc, host="", status="open", sig=None, ptype="misc", by=None,
               excerpt="", url="", sev=""):
    """Add an attack vector if not already present (deduped by signature)."""
    sig = sig or desc
    if any(p.get("sig") == sig for p in st["vectors"]):
        return None
    pid = _next_pid(st)
    st["vectors"].append({"id": pid, "host": host, "desc": desc, "status": status,
                          "type": ptype, "sig": sig, "added": _now(), "by": by,
                          "excerpt": excerpt[:1500], "url": url, "sev": sev})
    log_event("vector", f"#{pid} [{ptype}] {desc}" + (f" on {host}" if host else ""), d)
    return pid

USAGE_VECTOR = ('Usage: pentrail vector add "<desc>" [-t <type>]   |   '
                "pentrail vector <status> <id>   (status: open|working|dead|done)   |   vector rm <id>")

@with_lock
def cmd_vector(args):
    """One command for leads: no args lists them, 'add', a status verb, or 'rm'."""
    d = require_engagement()
    st = load_state(d)
    verb = (args.action or "").lower()
    rest = list(args.rest or [])
    if not verb or verb not in ("add", "rm", "del", "remove", *VALID_STATUS) and not verb.isdigit():
        return _list_vectors(st, verb or None, getattr(args, "status", None))
    if verb.isdigit() and rest and rest[0] in VALID_STATUS:      # 'vector 3 working'
        verb, rest = rest[0], [verb]
    if verb == "add":
        desc = " ".join(rest)
        if not desc:
            die(USAGE_VECTOR)
        ptype = (args.type or "misc").lower()
        pid = add_vector(d, st, desc, host=st.get("target", ""), ptype=ptype)
        save_state(d, st)
        ok(f"Attack vector #{pid} added [{ptype}]") if pid else info("Already tracked")
        return
    if not rest or not rest[0].isdigit():
        die(USAGE_VECTOR)
    pid = int(rest[0])
    p = next((p for p in st["vectors"] if p["id"] == pid), None)
    if not p:
        die(f"No attack vector #{pid}")
    if verb in ("rm", "del", "remove"):
        st["vectors"] = [x for x in st["vectors"] if x["id"] != pid]
        log_event("vector", f"#{pid} removed ({p['desc']})")
        ok(f"Removed vector #{pid}")
    else:
        p["status"] = verb
        log_event("vector", f"#{pid} -> {verb}  ({p['desc']})")
        ok(f"#{pid} set to {verb}")
    save_state(d, st)

def _list_vectors(st, want=None, status=None):
    paths = st["vectors"]
    if not paths:
        info("No attack vectors yet. They appear from 'pentrail capture' / 'pentrail ingest', "
             "or add one with 'pentrail vector add \"<desc>\" -t <type>'.")
        return
    if want:
        paths = [p for p in paths if p.get("type", "misc") == want]
        if not paths:
            info(f"No '{want}' attack vectors. Types in use: "
                 + ", ".join(sorted({p.get('type', 'misc') for p in st['vectors']})))
            return
    if status:
        paths = [p for p in paths if p["status"] == status]
        if not paths:
            info(f"No {status} attack vectors" + (f" of type '{want}'" if want else "") + ".")
            return
    # grouped as the studio's Leads board: Open, Working, Dead, Done, each with its count
    order = list(VALID_STATUS) + sorted({p["status"] for p in paths} - set(VALID_STATUS))
    first = True
    for s in order:
        group = sorted((p for p in paths if p["status"] == s), key=lambda p: p["id"])
        if not group:
            continue
        col = STATUS_COL.get(s, "")
        print(("" if first else "\n") + f"{col}{BOLD}{s.capitalize()} {len(group)}{N}")
        first = False
        for p in group:
            host = f" {DIM}[{p['host']}]{N}" if p.get("host") else ""
            fnd = f" {G}-> {p['finding']}{N}" if p.get("finding") else ""
            print(f"  {col}#{p['id']:<3}{N} {C}{p.get('type', 'misc'):<11}{N} {p['desc']}{host}{fnd}")
    openc = sum(1 for p in paths if p["status"] in ("open", "working"))
    label = (f"{status} " if status else "") + (f"'{want}' " if want else "")
    print(f"\n{B}{len(paths)} {label}attack vector{'' if len(paths) == 1 else 's'}{N}, {openc} still worth trying. "
          f"{DIM}Confirmed one? pentrail finding <id>{N}")

# ----------------------------------------------------------------------------- objectives (OPPLAN)
# What the engagement set out to achieve, borrowed from an OPPLAN: a goal, the host it is on,
# whether it is being worked, blocked (with the blocker) or met (with the evidence that proves
# it). It gives a round a purpose beyond "steps", and the report an "aims and outcomes" section.
OBJ_STATUS = ("open", "active", "blocked", "met", "dropped")
OBJ_COL = {"open": Y, "active": C, "blocked": R, "met": G, "dropped": DIM}
OBJ_ORDER = {"active": 0, "open": 1, "blocked": 2, "met": 3, "dropped": 4}

def _obj_id(s):
    """Accept 3, O3 or o3 as an objective id; None if it is not one."""
    m = re.match(r"[Oo]?(\d+)$", str(s or ""))
    return int(m.group(1)) if m else None

def add_objective(d, st, text, host="", by=None):
    oid = max((o["id"] for o in st.get("objectives", [])), default=0) + 1
    st.setdefault("objectives", []).append({"id": oid, "text": text, "status": "open",
        "host": host, "blocker": "", "evidence": "", "added": _now(), "by": by})
    log_event("objective", f"O{oid} {text}" + (f" on {host}" if host else ""), d, by)
    return oid

USAGE_OBJ = ('Usage: pentrail objective add "<goal>" [-t <host>]   |   pentrail objective '
             "<active|blocked|met|open|dropped> <id> [evidence|reason]   |   objective rm <id>")

@with_lock
def cmd_objective(args):
    """The engagement's objectives (what you set out to achieve): no args lists them, 'add',
    a status verb (active/blocked/met/open/dropped, with evidence or a reason), or 'rm'. PeTe
    may propose and advance them; dropping and removing are yours."""
    d = require_engagement()
    st = load_state(d)
    st.setdefault("objectives", [])
    verb = (args.action or "").lower()
    rest = list(args.rest or [])
    if not verb or (verb not in ("add", "rm", "del", "remove", *OBJ_STATUS) and _obj_id(verb) is None):
        return _list_objectives(st)
    if _obj_id(verb) is not None and rest and rest[0].lower() in OBJ_STATUS:   # 'objective 3 met F02'
        verb, rest = rest[0].lower(), [verb] + rest[1:]
    by = actor(getattr(args, "by", None))
    if by and verb in ("rm", "del", "remove", "dropped"):
        log_event("scope", f"blocked: objective {verb} {' '.join(rest)}  [the tester's call, as {by}]".rstrip(), d, by)
        err(f"BLOCKED: dropping or removing an objective is the tester's call, and this runs as {by}. "
            "Propose it to the tester instead.")
        sys.exit(3)
    if verb == "add":
        text = " ".join(rest).strip()
        if not text:
            die(USAGE_OBJ)
        oid = add_objective(d, st, text, host=(getattr(args, "host", None) or st.get("target", "")),
                            by=actor(getattr(args, "by", None)))
        save_state(d, st)
        ok(f"Objective O{oid} added")
        return
    oid = _obj_id(rest[0]) if rest else None
    if oid is None:
        die(USAGE_OBJ)
    o = next((o for o in st["objectives"] if o["id"] == oid), None)
    if not o:
        die(f"No objective O{oid}")
    extra = " ".join(rest[1:]).strip()
    if verb in ("rm", "del", "remove"):
        st["objectives"] = [x for x in st["objectives"] if x["id"] != oid]
        log_event("objective", f"O{oid} removed ({o['text']})")
        ok(f"Removed objective O{oid}")
    else:
        o["status"] = verb
        if verb == "blocked":
            o["blocker"] = extra
        elif verb == "met":
            o["evidence"], o["blocker"] = extra, ""
        log_event("objective", f"O{oid} -> {verb}" + (f": {extra}" if extra else "") + f"  ({o['text']})",
                  d, actor(getattr(args, "by", None)))
        ok(f"O{oid} set to {verb}" + (f" ({extra})" if extra else ""))
    save_state(d, st)

def _list_objectives(st):
    objs = st.get("objectives", [])
    if not objs:
        info('No objectives yet. Set what this engagement should achieve: '
             'pentrail objective add "read the backups dump" -t 10.10.10.5')
        return
    for o in sorted(objs, key=lambda o: (OBJ_ORDER.get(o["status"], 1), o["id"])):
        col = OBJ_COL.get(o["status"], "")
        host = f" {DIM}[{o['host']}]{N}" if o.get("host") else ""
        tail = (f" {R}- {o['blocker']}{N}" if o["status"] == "blocked" and o.get("blocker")
                else f" {G}-> {o['evidence']}{N}" if o["status"] == "met" and o.get("evidence") else "")
        print(f"  {col}O{str(o['id']):<3} {o['status']:<8}{N} {o['text']}{host}{tail}")
    openc = sum(1 for o in objs if o["status"] in ("open", "active", "blocked"))
    print(f"\n{B}{len(objs)} objective(s){N}, {openc} still open. "
          f"{DIM}Met one? pentrail objective met O<id> <F01|#12>{N}")

def render_objectives(st):
    """The objectives as a Markdown table for the report (aims and outcomes)."""
    out = ["| ID | Objective | Status | Evidence / blocker | Host |", "|---|---|---|---|---|"]
    for o in sorted(st.get("objectives", []), key=lambda o: (OBJ_ORDER.get(o["status"], 1), o["id"])):
        note = o.get("evidence") if o["status"] == "met" else o.get("blocker") if o["status"] == "blocked" else ""
        out.append(f"| O{o['id']} | {_cell(o['text'])} | {o['status']} | {_cell(note)} | {_cell(o.get('host'))} |")
    return "\n".join(out)

def cred_kind(secret):
    """Classify a secret so hashes and passwords can be separated later."""
    s = (secret or "").strip()
    if not s:
        return "username"
    if re.fullmatch(r"[0-9a-fA-F]{32}", s):
        return "ntlm"
    if s.startswith("$") or re.fullmatch(r"[0-9a-fA-F]{40,}", s):
        return "hash"
    return "password"

def cred_entry(user="", secret="", host="", src="manual", kind=None):
    return {"user": user, "secret": secret, "kind": kind or cred_kind(secret),
            "host": host, "src": src, "added": f"{datetime.now():%Y-%m-%d %H:%M:%S}"}

def cred_sig(c):
    return f"{c.get('user','').lower()}|{c.get('secret','')}|{c.get('kind','')}"

def cred_str(c):
    if c["kind"] == "username":
        return c["user"]
    return f"{c['user']}:{c['secret']}" if c["user"] else c["secret"]

def _norm_creds(st):
    """Tolerate older string-form creds, upgrade them to dicts in memory."""
    out = []
    for c in st.get("creds", []):
        if isinstance(c, dict):
            out.append(c)
        else:  # legacy "key=value" or "user:pass" string
            txt = str(c)
            if "=" in txt and txt.split("=", 1)[0].lower() in ("user", "username", "login"):
                out.append(cred_entry(user=txt.split("=", 1)[1], src="legacy"))
            elif ":" in txt:
                u, s = txt.split(":", 1); out.append(cred_entry(user=u, secret=s, src="legacy"))
            else:
                out.append(cred_entry(secret=txt.replace("password=", "").replace("pass=", ""), src="legacy"))
    st["creds"] = out
    return out

def add_cred(st, c):
    """Add a structured credential if new. Returns True when added."""
    _norm_creds(st)
    if any(cred_sig(x) == cred_sig(c) for x in st["creds"]):
        return False
    st["creds"].append(c)
    return True

def cmd_creds(args):
    d = require_engagement()
    st = load_state(d)
    creds = _norm_creds(st)
    what = getattr(args, "what", None)

    # plain, pipe-friendly sub-lists: pentrail creds users > users.txt
    if what in ("users", "passwords", "hashes"):
        if what == "users":
            vals = [c["user"] for c in creds if c.get("user")]
        elif what == "passwords":
            vals = [c["secret"] for c in creds if c["kind"] == "password"]
        else:
            vals = [c["secret"] for c in creds if c["kind"] in ("hash", "ntlm")]
        seen = set()
        for v in vals:
            if v not in seen:
                seen.add(v); print(v)
        return
    if what == "export":
        return _creds_export(d, creds, args.rest[0] if args.rest else None)

    if not creds:
        info("No credentials yet. Captured automatically, or add one with "
             "'pentrail cred add <user>:<secret>'  (user:pass, user:hash, or just a hash).")
        return
    for i, c in enumerate(creds, 1):
        host = f" {DIM}@{c['host']}{N}" if c.get("host") else ""
        print(f"  {i:>2}. {C}{c['kind']:<9}{N} {cred_str(c)}{host}")
    u = len({c['user'] for c in creds if c.get('user')})
    h = sum(1 for c in creds if c['kind'] in ('hash', 'ntlm'))
    print(f"\n{B}{len(creds)} credential(s){N}: {u} user(s), {h} hash(es). "
          "Build lists with 'pentrail creds users|passwords|hashes', "
          "or 'pentrail creds export'.")

def _creds_export(d, creds, dest=None):
    out = Path(dest) if dest else (d / "loot")
    out.mkdir(parents=True, exist_ok=True)
    users = sorted({c["user"] for c in creds if c.get("user")})
    pws = sorted({c["secret"] for c in creds if c["kind"] == "password"})
    hashes = sorted({c["secret"] for c in creds if c["kind"] in ("hash", "ntlm")})
    wrote = []
    for name, vals in (("users.txt", users), ("passwords.txt", pws), ("hashes.txt", hashes)):
        if vals:
            (out / name).write_text("\n".join(vals) + "\n")
            wrote.append(f"{out/name} ({len(vals)})")
    if not wrote:
        info("Nothing to export yet."); return
    for w in wrote:
        ok(w)
    tgt = current_target() or "<target>"
    print(f"\n{B}Use them (authorized targets only):{N}")
    if users and pws:
        print(f"  spray : netexec smb {tgt} -u {out/'users.txt'} -p {out/'passwords.txt'} --no-bruteforce")
        print(f"  brute : hydra -L {out/'users.txt'} -P {out/'passwords.txt'} {tgt} ssh")
    if hashes:
        print(f"  crack : hashcat -m 1000 {out/'hashes.txt'} <wordlist>   # 1000=NTLM, 0=raw-MD5")
        print(f"  pth   : netexec smb {tgt} -u <user> -H {out/'hashes.txt'}")
    log_event("creds", f"exported to {out}")

@with_lock
def cmd_cred(args):
    if args.action in (None, "list", "users", "passwords", "hashes", "export"):
        args.what = None if args.action == "list" else args.action
        return cmd_creds(args)
    d = require_engagement()
    st = load_state(d)
    if args.action in ("rm", "del", "remove"):
        creds = _norm_creds(st)
        if not args.rest or not args.rest[0].isdigit():
            die("Usage: pentrail cred rm <n>   (n from 'pentrail creds')")
        n = int(args.rest[0])
        if not (1 <= n <= len(creds)):
            die(f"No credential #{n} (see 'pentrail creds')")
        gone = creds.pop(n - 1)
        save_state(d, st)
        log_event("cred", f"removed {cred_str(gone)}")
        ok(f"Removed credential #{n}: {cred_str(gone)}")
        return
    if args.action != "add" or not args.rest:
        die("Usage: pentrail cred add <user>:<secret> [host]  |  pentrail cred rm <n>")
    val = args.rest[0]
    host = args.rest[1] if len(args.rest) > 1 else current_target()
    if ":" in val:
        user, secret = val.split(":", 1)
        c = cred_entry(user=user, secret=secret, host=host)
    else:
        c = cred_entry(secret=val, host=host)   # hash-only or lone password
    if c["secret"] and _sha(c["secret"]) in load_redacts():
        info("That value is on your redact list (your own secret); not storing.")
        return
    if add_cred(st, c):
        save_state(d, st)
        log_event("cred", f"{cred_str(c)} [{c['kind']}] (manual)")
        ok(f"Stored {c['kind']}: {cred_str(c)}")
    else:
        info("Already stored")

@with_lock
def cmd_flag(args):
    d = require_engagement()
    st = load_state(d)
    st.setdefault("flags", [])
    value = " ".join(args.value) if args.value else ""
    if not value:
        if not st["flags"]:
            info("No flags yet. Record one with 'pentrail flag user <value>'."); return
        for f in st["flags"]:
            print(f"  {f['name']:<6} {f['value']}  {DIM}{f.get('host','')} {f.get('added','')}{N}")
        return
    tgt = current_target()
    st["flags"].append({"name": args.name, "value": value, "host": tgt,
                        "added": f"{datetime.now():%Y-%m-%d %H:%M:%S}"})
    h = _find_host(st, tgt) if tgt else None
    owned_msg = ""
    if h and not h["owned"] and args.name.lower() in ("user", "root", "system", "admin"):
        h["owned"] = True
        owned_msg = f", {tgt} marked owned"
    save_state(d, st)
    log_event("flag", f"{args.name} on {tgt or '?'}: {value}")
    ok(f"Flag '{args.name}' stored{owned_msg}")

@with_lock
def cmd_set(args):
    """Project facts you want to keep handy: domain, dc-ip, base-dn, url, ..."""
    d = require_engagement()
    st = load_state(d)
    st.setdefault("facts", {})
    if not args.key:
        if not st["facts"]:
            info("No facts yet. Set one with 'pentrail set domain blackfield.local'."); return
        for k, v in st["facts"].items():
            print(f"  {k:<12} {v}")
        return
    if not args.value:
        print(st["facts"].get(args.key, ""))
        return
    val = " ".join(args.value)
    st["facts"][args.key] = val
    save_state(d, st)
    log_event("fact", f"{args.key} = {val}")
    ok(f"{args.key} = {val}")

@with_lock
def cmd_focus(args):
    """What you are working on right now, shown on the home screen and in status."""
    d = require_engagement()
    st = load_state(d)
    if not args.text:
        cur = st.get("focus")
        info(f"Current focus: {cur}") if cur else info("No focus set. 'pentrail focus \"LDAP enum\"'.")
        return
    st["focus"] = " ".join(args.text)
    save_state(d, st)
    log_event("focus", st["focus"])
    ok(f"Focus: {st['focus']}")
ANSI = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]")
INTERESTING = re.compile(
    r"admin|login|logon|upload|backup|dev|test|api|config|\.git|phpmyadmin|"
    r"wp-admin|wp-login|dashboard|console|cgi-bin|robots|\.bak|\.old|\.zip|\.sql|"
    r"private|secret|portal|manage|backup|password|credential|\.env|server-status|"
    r"phpinfo|setup|install|register|user", re.I)

def strip_ansi(text):
    return ANSI.sub("", text)

# --- redaction of the operator's OWN secrets --------------------------------
# You register your own credentials once; pentrail stores only their SHA-256 and
# scrubs them to [REDACTED] in anything it captures, so your login to a tool is
# never written to the logbook or evidence. Hashes only: the values stay secret.
SECRET_TOKEN = re.compile(r"[^\s\"'`=:%@<>(){}\[\],;|&]+")

def _sha(s):
    return hashlib.sha256(s.encode("utf-8", "surrogatepass")).hexdigest()

def load_redacts():
    try:
        return {h for h in REDACT_FILE.read_text().split() if h}
    except OSError:
        return set()

def redact_text(text, hashes=None):
    """Replace any token whose hash is on the operator's redact list. Returns
    (clean_text, count). Works on delimiter-separated occurrences."""
    hashes = load_redacts() if hashes is None else hashes
    if not hashes:
        return text, 0
    n = 0
    def repl(m):
        nonlocal n
        if _sha(m.group(0)) in hashes:
            n += 1
            return "[REDACTED]"
        return m.group(0)
    return SECRET_TOKEN.sub(repl, text), n

def cmd_redact(args):
    REDACT_FILE.parent.mkdir(parents=True, exist_ok=True)
    cur = load_redacts()
    act = args.action
    if act == "add":
        if not args.rest:
            die("Usage: pentrail redact add <value> [value...]   (your own creds/tokens)")
        added = 0
        for v in args.rest:
            if len(v) < 6:
                warn(f"'{v}' is short and may redact unrelated text; adding anyway.")
            h = _sha(v)
            if h not in cur:
                cur.add(h); added += 1
        REDACT_FILE.write_text("\n".join(sorted(cur)) + "\n")
        try:
            os.chmod(REDACT_FILE, 0o600)
        except OSError:
            pass
        ok(f"Stored {added} secret(s) as hashes (the values themselves are never written).")
        ok("From now on these are scrubbed to [REDACTED] in captures and never logged.")
    elif act == "list":
        info(f"{len(cur)} secret(s) on the redact list  ({REDACT_FILE})")
        print(f"{DIM}Stored as SHA-256 hashes only; the values are not kept.{N}")
    elif act in ("clear", "clean", "reset"):
        REDACT_FILE.unlink(missing_ok=True)
        ok("Redact list cleared.")
    else:
        die("Usage: pentrail redact add <value...> | list | clear")

# Smart tagging: recognisable signals in tool output -> a typed attack vector.
# (regex, type, description). Patterns are deliberately specific to avoid noise.
VULN_SIGNS = [
    (r"root:.*?:0:0:.*?:/root", "lfi", "LFI / path traversal: /etc/passwd contents in a response"),
    (r"\[boot loader\]|\\WINDOWS\\|\[fonts\]", "lfi", "LFI: Windows system file contents in a response"),
    (r"error in your SQL syntax|SQL syntax.*?MySQL|mysql_fetch|mysqli?_\w+\(\)|ORA-\d{5}|"
     r"SQLSTATE\[|Unclosed quotation mark|PostgreSQL.*?ERROR|Microsoft OLE DB Provider for SQL",
     "sqli", "SQL error reflected: possible SQLi"),
    (r"uid=\d+\([^)]+\)\s+gid=\d+", "rce", "command execution confirmed (id output seen)"),
    (r"nt authority\\system|whoami.*?\n.*?\\", "rce", "command execution on Windows (whoami output)"),
    (r"Anonymous FTP login allowed|230 Login successful.*anonymous", "ftp", "anonymous FTP login allowed"),
    (r"ms17-010|EternalBlue", "smb", "SMB MS17-010 (EternalBlue) flagged by a script"),
    (r"smb-vuln-\S+:\s*\n\s*VULNERABLE", "smb", "SMB vulnerability flagged by nmap"),
    (r"NULL session|Allowing null session", "smb", "SMB null session allowed"),
    (r"\b(anonymous|guest)\b.*\bbind\b|LDAP.*anonymous", "misc", "anonymous LDAP bind possible"),
    (r"\.git/HEAD|ref:\s*refs/heads", "web", "exposed .git repository"),
    (r"server-status|/phpinfo\.php|phpinfo\(\)", "web", "info-disclosure page exposed"),
    (r"(?:sudo\s+-l|may run the following).*\(ALL(?:\s*:\s*ALL)?\)\s*(?:NOPASSWD:)?\s*ALL",
     "sudo", "sudo rights allow running anything (sudo -l)"),
    (r"NOPASSWD:", "sudo", "passwordless sudo entry seen (sudo -l)"),
    (r"-rws|\brwsr-xr-x\b", "suid", "SUID binary seen: check GTFOBins"),
    (r"CVE-\d{4}-\d{3,}", "misc", "CVE referenced in output"),
    (r"default credentials|admin:admin|admin:password|credentials are valid", "default-cred",
     "default/weak credentials indicated"),
]

def web_type(path):
    p = path.lower()
    if "upload" in p:
        return "upload", "upload point"
    if ".git" in p:
        return "web", "exposed .git"
    if any(k in p for k in ("login", "admin", "signin", "logon")):
        return "web", "auth surface"
    return "web", ""

# When a pentrail command runs *inside* a capture, 'script' records its own output
# too. We bracket that output with an invisible APC sentinel (ESC _ ... ESC \, which
# terminals do not display) so the capture parser can drop it - otherwise viewing your
# logbook/vectors/creds during a capture would be re-ingested as findings, and repeat
# captures would keep re-logging the same data. See main() and _strip_capture_echo.
CAP_BEGIN = "\x1b_pentrail\x1b\\"
CAP_END = "\x1b_/pentrail\x1b\\"
_CAP_ANY = re.compile(r"\x1b_/?pentrail(?:=[0-9a-f]*)?\x1b\\")
# Every capture has a random key. The shell hook signs its command markers with it and
# pentrail signs the brackets around its own output, so output a target controls (a web
# page you curl, a banner, a file you cat) cannot add, end or hide a command in the record.
CAPTURE_KEY_ENV = "PENTRAIL_CAPTURE_KEY"

def cap_begin(key=None):
    key = os.environ.get(CAPTURE_KEY_ENV, "") if key is None else key
    return f"\x1b_pentrail={key}\x1b\\" if key else CAP_BEGIN

def cap_end(key=None):
    key = os.environ.get(CAPTURE_KEY_ENV, "") if key is None else key
    return f"\x1b_/pentrail={key}\x1b\\" if key else CAP_END

def _strip_capture_echo(text, key=None):
    """Remove pentrail's own recorded output (between its brackets) before parsing, so a
    capture never re-ingests what you merely viewed with pentrail during it. With the
    capture's key only brackets signed with it count; any other bracket is dropped."""
    b, e = cap_begin(key or ""), cap_end(key or "")
    text = re.sub(re.escape(b) + r".*?" + re.escape(e), "", text, flags=re.S)
    return _CAP_ANY.sub("", text)
def parse_intel(text):
    """Built-in rules: pull leads out of tool output. Returns a dict of findings."""
    text = strip_ansi(text)
    web, ports, hosts, creds, vulns, facts = {}, {}, set(), [], [], {}

    # dir brute-forcers: gobuster, ffuf, dirsearch, feroxbuster, dirb
    for m in re.finditer(r"(/[^\s'\"]*?)\s*\(Status:\s*(\d{3})\)", text):       # gobuster/dirb
        web[m.group(1)] = int(m.group(2))
    for m in re.finditer(r"(/[^\s'\"]*?)\s*\[Status:\s*(\d{3})", text):          # ffuf
        web.setdefault(m.group(1), int(m.group(2)))
    for m in re.finditer(r"^(\d{3})\s+GET\s+.*?\s(https?://\S+)", text, re.M):   # feroxbuster
        path = re.sub(r"^https?://[^/]+", "", m.group(2)) or "/"
        web.setdefault(path, int(m.group(1)))
    for m in re.finditer(r"^\[(\d{3})\]\s+(/\S+)", text, re.M):                  # dirsearch
        web.setdefault(m.group(2), int(m.group(1)))

    # nmap open ports
    for m in re.finditer(r"^(\d+)/(?:tcp|udp)\s+open\s+(\S+)", text, re.M):
        ports[int(m.group(1))] = m.group(2)
    for m in re.finditer(r"(\d+)/open/(?:tcp|udp)//([^/]*)/", text):
        ports.setdefault(int(m.group(1)), m.group(2) or "unknown")

    # hostnames (*.htb / *.local and the like) - candidates for /etc/hosts
    for m in re.finditer(r"\b([a-z0-9][a-z0-9.-]*\.(?:htb|local|lab|box|thm))\b", text, re.I):
        hosts.add(m.group(1).lower())

    # credentials seen in output (your own lab data), as structured entries
    def _add(c):
        if c not in creds:
            creds.append(c)
    # secretsdump / pwdump:  user:rid:lm:nt:::
    for m in re.finditer(r"^(\S+?):\d+:[0-9a-fA-F]{32}:([0-9a-fA-F]{32}):::", text, re.M):
        _add({"user": m.group(1), "secret": m.group(2), "kind": "ntlm"})
    # user:pass style hits (hydra / netexec), line by line so nothing crosses lines
    for line in text.splitlines():
        if ":::" in line:            # a secretsdump line, already handled above
            continue
        m = re.search(r"(?:valid|found|success|login)\b.*?\b([A-Za-z0-9._\\-]{2,}):([^/\s]\S{2,})", line, re.I)
        # skip URL/host:port noise ("...found at http://10.10.10.5:8080/admin")
        if m and "/" not in m.group(2) and m.group(1).lower() not in (
                "http", "https", "ftp", "ftps", "ssh", "smb", "ldap", "mysql", "mssql", "rdp"):
            _add({"user": m.group(1), "secret": m.group(2), "kind": cred_kind(m.group(2))})
    # labelled user=/password= - stop the value at a delimiter so comma/semicolon-joined
    # pairs don't swallow the next field ("username=admin,password=Secret1")
    for m in re.finditer(r"\b(user(?:name)?|login)\s*[:=]\s*([^\s,;|]{2,})", text, re.I):
        _add({"user": m.group(2), "secret": "", "kind": "username"})
    for m in re.finditer(r"\b(pass(?:word)?|pwd|passwd|secret)\s*[:=]\s*([^\s,;|]{3,})", text, re.I):
        _add({"user": "", "secret": m.group(2), "kind": cred_kind(m.group(2))})

    # project facts (domain especially) from common tools
    for pat in (r"(?:DNS[_ ]?Domain[_ ]?Name|Domain(?: Name)?)\s*[:=]\s*([A-Za-z0-9][A-Za-z0-9.-]+)",
                r"defaultNamingContext:\s*((?:DC=[^,\s]+,?)+)"):
        m = re.search(pat, text, re.I)
        if m:
            val = m.group(1)
            if val.upper().startswith("DC="):
                val = ".".join(re.findall(r"DC=([^,\s]+)", val, re.I))
            facts["domain"] = val.lower().strip(".")
            break

    # smart tagging: vulnerability-type signals
    for pat, vtype, desc in VULN_SIGNS:
        m = re.search(pat, text, re.I)
        if m:
            token = re.sub(r"\s+", " ", m.group(0))[:30].lower()
            vulns.append((vtype, desc, f"vuln:{vtype}:{token}"))

    return {"web": web, "ports": ports, "hosts": sorted(hosts),
            "creds": creds[:50], "vulns": vulns, "facts": facts}

# ----------------------------------------------------------------------------- reading a capture
# The capture shell marks every command with two invisible APC sequences (terminals
# do not display them): B carries start time, folder, the command line and the
# values of the variables it uses; E carries the exit code and end time. That lets
# pentrail tie every piece of output to the command that produced it.
_MARK_RE = re.compile(r"\x1b_pentrail:(B|E):([^\x1b]*)\x1b\\")
_ESC_SEQ = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"     # OSC (window titles)
    r"|\x1b[P^_X][^\x1b]*\x1b\\"             # DCS / PM / APC / SOS strings
    r"|\x1b\[[0-?]*[ -/]*[@-~]"              # CSI: colours, cursor movement
    r"|\x1b[()][A-Za-z0-9]|\x1b[=>78DEHMNOZc]")

_ANY_MARK = re.compile(r"\x1b_pentrail:(?:([0-9a-f]+):)?(B|E):([^\x1b]*)\x1b\\")

def strip_markers(text):
    return _CAP_ANY.sub("", _ANY_MARK.sub("", text))

def trusted_markers(text, key):
    """Text with only this capture's markers left as markers (in the plain form the parser
    reads). A marker without the capture's key was printed by something else and becomes
    visible text, so it can neither add nor end a command. key None: a capture started
    before markers had keys; '' (a saved file): no marker is trusted."""
    if key is None:
        return text
    def one(m):
        if key and m.group(1) == key:
            return f"\x1b_pentrail:{m.group(2)}:{m.group(3)}\x1b\\"
        return m.group(0).replace("\x1b", "")
    return _ANY_MARK.sub(one, text)

def _end_tag(key):
    return b"\x1b_pentrail:" + (key.encode() + b":" if key else b"") + b"E:"

def clean_terminal(text):
    """Terminal recording -> plain text: escapes removed, progress bars collapsed
    (keep what is left after the last carriage return), backspaces applied."""
    text = _ESC_SEQ.sub("", text).replace("\r\n", "\n")
    out = []
    for line in text.split("\n"):
        if "\r" in line:
            parts = [p for p in line.split("\r") if p.strip()]
            line = parts[-1] if parts else ""
        while "\x08" in line:
            new = re.sub(r"[^\x08]\x08", "", line, count=1)
            if new == line:
                line = line.replace("\x08", "")
                break
            line = new
        out.append(line)
    return "\n".join(out)

def _decode_begin(payload):
    try:
        raw = base64.b64decode(payload).decode("utf-8", "replace")
    except (ValueError, TypeError):
        return None
    parts = raw.split("\x1f")
    if len(parts) < 3:
        return None
    try:
        ts = float(parts[0])
    except ValueError:
        ts = time.time()
    values = dict(p.split("=", 1) for p in parts[3:] if "=" in p)
    return {"typed": parts[2], "ts": ts, "cwd": parts[1], "values": values,
            "rc": None, "end": None, "out": "", "marked": True}

def split_segments(text):
    """Split a recording into command segments. Without markers (another shell,
    or 'capture --plain') the text is split at recognisable prompt lines instead."""
    segs, cur, pos, found = [], None, 0, False
    for m in _MARK_RE.finditer(text):
        found = True
        chunk = text[pos:m.start()]
        if cur:
            cur["out"] += chunk
        if m.group(1) == "B":
            if cur:
                segs.append(cur)
            cur = _decode_begin(m.group(2))
            if cur:
                cur["mark"] = m.group(2)
        elif cur:
            rc, _, end = m.group(2).partition(":")
            cur["rc"] = int(rc) if rc.lstrip("-").isdigit() else None
            try:
                cur["end"] = float(end)
            except ValueError:
                pass
            segs.append(cur)
            cur = None
        pos = m.end()
    if cur:
        cur["out"] += text[pos:]
        segs.append(cur)
    if found:
        return segs
    clean = clean_terminal(text)
    return [{"typed": c, "ts": None, "cwd": None, "values": {}, "rc": None, "end": None,
             "out": out, "marked": False, "clean": True} for c, out in split_prompts(clean)]

# Local prompts, for recordings without markers: Kali's two-line zsh prompt, the
# classic user@host:dir$ and [user@host dir]$.
_PROMPT = re.compile(r"^(?:└─[$#]|\(?[\w.-]*\)?\s*[\w.-]+@[\w.-]+:[^\s$#]*\s?[$#]"
                     r"|\[[\w.-]+@[\w.-]+[^\]]*\][$#])\s+(\S.*)$")

def split_prompts(text):
    """[(command or None, output)] split at prompt lines."""
    out, cmd, buf = [], None, []
    for line in text.split("\n"):
        m = _PROMPT.match(line)
        if m:
            if buf or cmd:
                out.append((cmd, "\n".join(buf)))
            cmd, buf = m.group(1).strip(), []
        else:
            buf.append(line)
    if buf or cmd:
        out.append((cmd, "\n".join(buf)))
    return out

# --- turning output into findings ---------------------------------------------------
NMAP_REPORT = re.compile(r"^Nmap scan report for (?:(\S+) \(([\d.]+|[0-9a-f:]+)\)|(\S+))\s*$", re.I)
NMAP_PORT = re.compile(r"^(\d{1,5})/(tcp|udp)\s+open\s+(\S+)(?:[ \t]+(\S.*?))?\s*$")
NMAP_GREP = re.compile(r"^Host:\s+(\S+)\s+\(([^)]*)\)\s+Ports:\s+(.*)$")
NMAP_GREP_PORT = re.compile(r"(\d+)/open/(tcp|udp)/[^/]*/([^/]*)/[^/]*/([^/]*)/")
BARE_NAME = re.compile(r"^\s*((?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})\.?\s*$", re.I)
URL_ANY = re.compile(r"https?://[^\s'\"<>\])}]+", re.I)
SUBDOMAIN_TOOLS = ("subfinder", "amass", "assetfinder", "findomain", "dnsx", "puredns",
                   "shuffledns", "chaos", "gobuster", "ffuf", "dnsrecon", "dnsenum", "massdns")
URL_TOOLS = ("httpx", "katana", "gospider", "hakrawler", "gau", "waybackurls", "feroxbuster",
             "urlfinder", "dirsearch")

def _url_host(url):
    try:
        u = urlsplit(url)
        return (u.hostname or "").lower(), u
    except ValueError:
        return "", None

def _norm_url(url):
    host, u = _url_host(url)
    if not u or not host:
        return url
    default = {"http": 80, "https": 443}.get(u.scheme)
    port = f":{u.port}" if u.port and u.port != default else ""
    path = u.path or "/"
    return f"{u.scheme}://{host}{port}{path}" + (f"?{u.query}" if u.query else "")

def _cmd_context(cmd, scope):
    """What a command line tells the parser: its program, the hosts it targets,
    the URL template (-u http://x/FUZZ) and a Host: header template."""
    prog = prog_of(cmd) if cmd else ""
    hosts = []
    if cmd:
        for h in hosts_in_command(cmd, None, scope):
            if h["header"] or h["net"] is not None or h["range"]:
                continue
            v = scope.verdict(h["host"]) if not h["placeholder"] else "in"
            if v in ("in", "none", "conflict") and h["host"] not in hosts and not h["placeholder"]:
                hosts.append(h["host"])
    url = None
    m = URL_ANY.search(cmd or "")
    if m:
        url = m.group(0).rstrip("'\"")
    hh = re.search(r"Host:\s*([^\s'\"]+)", cmd or "", re.I)
    return {"cmd": cmd, "prog": prog, "hosts": hosts, "url": url,
            "host_header": hh.group(1).lower() if hh else None}

def _join(base, word):
    """ffuf/wfuzz: put the fuzzed word into the URL template; gobuster: base + path."""
    if base and "FUZZ" in base:
        return base.replace("FUZZ", word.lstrip("/") if base.split("FUZZ")[0].endswith("/") else word)
    if base:
        return base.rstrip("/") + "/" + word.lstrip("/")
    return word if word.startswith("/") else "/" + word

def analyze(text, ctx):
    """Findings in one command's (clean) output. Hosts are left unresolved where
    the output does not name one; apply_findings() decides with the command's
    targets and the scope."""
    F = {"ports": [], "web": [], "names": [], "hosts": [], "vulns": [], "creds": [], "facts": {}}
    prog, base = ctx["prog"], ctx["url"]
    cur = None                                      # host of the current nmap report block
    ffuf_status = None
    for line in text.split("\n"):
        s = line.strip()
        if not s:
            continue
        m = NMAP_REPORT.match(s)
        if m:
            name, ip, bare = m.groups()
            cur = (ip or bare).lower()
            F["hosts"].append((cur, "", ""))
            if name:
                F["names"].append((name.lower(), cur))
            continue
        m = NMAP_PORT.match(s)
        if m:
            F["ports"].append((cur, int(m.group(1)), m.group(2), m.group(3), (m.group(4) or "").strip()))
            continue
        m = NMAP_GREP.match(s)
        if m:
            F["hosts"].append((m.group(1), "", ""))
            if m.group(2):
                F["names"].append((m.group(2).lower(), m.group(1)))
            for pm in NMAP_GREP_PORT.finditer(m.group(3)):
                F["ports"].append((m.group(1), int(pm.group(1)), pm.group(2), pm.group(3) or "unknown",
                                   pm.group(4).replace("|", "/")))
            continue
        m = re.match(r"^(?:Open\s+)?(\d+\.\d+\.\d+\.\d+):(\d{1,5})$", s) if prog in ("rustscan", "naabu") \
            else re.match(r"^Discovered open port (\d+)/(tcp|udp) on (\S+)", s)
        if m:
            if prog in ("rustscan", "naabu"):
                F["ports"].append((m.group(1), int(m.group(2)), "tcp", "", ""))
            else:
                F["ports"].append((m.group(3), int(m.group(1)), m.group(2), "", ""))
            continue
        m = re.search(r"Did not follow redirect to https?://([^/\s:]+)", s) or \
            re.search(r"commonName=([^\s/,]+)", s) or re.search(r"DNS_(?:Computer|Tree)_Name:\s*(\S+)", s)
        if m and not m.group(1).startswith("*"):
            F["names"].append((m.group(1).lower().rstrip("."), cur))
        for dm in re.finditer(r"DNS:([^\s,]+)", s):
            if not dm.group(1).startswith("*"):
                F["names"].append((dm.group(1).lower(), cur))
        m = re.match(r"^\|?\s*Service Info:.*?OS: ([^;,]+)", s) or re.match(r"^OS details: (.+)$", s)
        if m and cur:
            F["hosts"].append((cur, "", m.group(1).strip()))
        # directory brute-forcers
        m = re.match(r"^(/\S*)\s+\(Status:\s*(\d{3})\)", s)                        # gobuster dir
        if m:
            F["web"].append((None, _join(base, m.group(1)), int(m.group(2)), "")); continue
        m = re.match(r"^\[Status: (\d{3}), Size: (\d+)", s)                        # ffuf -v header
        if m:
            ffuf_status = int(m.group(1)); continue
        m = re.match(r"^\| URL \| (\S+)", s)                                       # ffuf -v URL
        if m:
            F["web"].append((None, m.group(1), ffuf_status, "")); continue
        m = re.match(r"^(\S+)\s+\[Status: (\d{3}), Size: (\d+)", s)               # ffuf
        if m:
            word = m.group(1)
            if ctx["host_header"] and "fuzz" in ctx["host_header"]:
                F["names"].append((ctx["host_header"].replace("fuzz", word.lower()), None))
            else:
                F["web"].append((None, _join(base, word), int(m.group(2)), ""))
            continue
        m = re.match(r"^(\d{3})\s+(?:GET|POST|HEAD|PUT|OPTIONS|PATCH|DELETE)\s+.*?\s(https?://\S+)", s)  # feroxbuster
        if m:
            F["web"].append((None, m.group(2), int(m.group(1)), "")); continue
        m = re.match(r"^\[\d\d:\d\d:\d\d\]\s+(\d{3})\s+-\s+\S+\s+-\s+(\S+)", s) or \
            re.match(r"^\[(\d{3})\]\s+(/\S+)", s)                                    # dirsearch
        if m:
            F["web"].append((None, m.group(2) if "://" in m.group(2) else _join(base, m.group(2)),
                             int(m.group(1)), "")); continue
        m = re.match(r"^\+ (https?://\S+) \(CODE:(\d{3})", s)                       # dirb
        if m:
            F["web"].append((None, m.group(1), int(m.group(2)), "")); continue
        m = re.match(r"^==> DIRECTORY: (https?://\S+)", s)
        if m:
            F["web"].append((None, m.group(1), None, "directory")); continue
        m = re.match(r'^\d{9}:\s+(\d{3})\s+\d+ L\s+\d+ W\s+\d+ Ch\s+"(.*)"', s)     # wfuzz
        if m:
            F["web"].append((None, _join(base, m.group(2)), int(m.group(1)), "")); continue
        # names: vhost / dns brute-force and subdomain tools
        m = re.match(r"^Found:\s+(\S+)(?:\s+(?:\(?Status:\s*(\d{3}))?)?", s)       # gobuster vhost/dns
        if m and "." in m.group(1) and not m.group(1).startswith("/"):
            F["names"].append((m.group(1).lower(), None)); continue
        m = re.match(r"^(\S+) \(FQDN\) --> \w+ --> (\S+) \((IPAddress|FQDN)\)", s)  # amass
        if m:
            F["names"].append((m.group(1).lower(), m.group(2) if m.group(3) == "IPAddress" else None))
            if m.group(3) == "FQDN":
                F["names"].append((m.group(2).lower(), None))
            continue
        m = re.match(r"^([a-z0-9][\w.-]*\.[a-z]{2,})\s+\[(\d+\.\d+\.\d+\.\d+)\]$", s, re.I)  # dnsx
        if m:
            F["names"].append((m.group(1).lower(), m.group(2))); continue
        m = BARE_NAME.match(s)
        if m and prog in SUBDOMAIN_TOOLS:
            F["names"].append((m.group(1).lower(), None)); continue
        # probes and fingerprints
        m = re.match(r"^(https?://\S+)\s+\[(\d{3})[^\]]*\]\s*(.*)$", s)              # httpx / whatweb
        if m:
            F["web"].append((None, m.group(1), int(m.group(2)),
                             re.sub(r"\s+", " ", m.group(3).replace("[", "").replace("]", ";"))[:160]))
            continue
        m = re.match(r"^(?:\[[\d:\-TZ. ]+\]\s+)?\[([\w.:/-]+)\]\s+\[(\w+)\]\s+\[(info|low|medium|high|critical)\]\s+(\S+)(.*)$",
                     s, re.I)                                                         # nuclei
        if m:
            tid, sev, where = m.group(1), m.group(3).lower(), m.group(4)
            vt = next((t for t in ("sqli", "lfi", "rce", "xss", "ssrf", "xxe", "upload", "default-login")
                       if t in tid.lower()), "web")
            vt = "default-cred" if vt == "default-login" else vt
            F["vulns"].append((_url_host(where)[0] or None, vt, f"{tid} ({sev}) at {where}{m.group(5)[:80]}",
                               f"nuclei:{tid}:{where}", s, "working" if sev in ("medium", "high", "critical") else "open",
                               sev))
            continue
        m = re.match(r"^\+ (?:(?:GET|POST|OPTIONS|HEAD)\s+)?(/\S*?):\s+(.+)$", s)   # nikto
        if m and prog == "nikto":
            F["web"].append((None, _join(base, m.group(1)), None, m.group(2)[:120])); continue
        m = re.match(r"^(?:< )?HTTP/[\d.]+ (\d{3})", s) or re.search(r"awaiting response\.\.\. (\d{3})", s)
        if m and prog in ("curl", "wget", "http", "https") and base:
            F["web"].append((None, base, int(m.group(1)), "")); base = None
    if prog in ("curl", "wget", "http", "https") and base and text.strip():
        F["web"].append((None, base, None, ""))                     # requested, status not shown
    if prog in URL_TOOLS:
        for um in URL_ANY.finditer(text):
            F["web"].append((None, um.group(0).rstrip(".,"), None, ""))
    gen = parse_intel(text)                                          # the general rules
    F["creds"], F["facts"] = gen["creds"], gen["facts"]
    for h in gen["hosts"]:
        F["names"].append((h, None))
    for vtype, desc, sig in gen["vulns"]:
        mm = None
        for pat, vt, dsc in VULN_SIGNS:
            if dsc == desc:
                mm = re.search(pat, text, re.I)
                break
        F["vulns"].append((None, vtype, desc, sig, _excerpt(text, mm.start() if mm else 0), "working", ""))
    return F

def _excerpt(text, pos, before=2, after=6):
    lines = text.split("\n")
    upto = text[:pos].count("\n")
    return "\n".join(lines[max(0, upto - before):upto + after + 1])[:1200].strip("\n")

def add_command(st, seg, phase, file_rel, hosts, cmd=None):
    """Record the command that found something (or touched a target); returns its id.
    A command from a capture also keeps the lines it spans in the recording, for
    'pentrail show'."""
    cmd = redact_text(cmd if cmd is not None else seg.get("cmd") or "")[0]
    ts = seg.get("ts")
    stamp = datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else _now()
    for c in st["commands"]:
        if c["cmd"] == cmd and c["ts"] == stamp:
            for h in hosts:
                if h not in c["hosts"]:
                    c["hosts"].append(h)
            return c["id"]
    cid = max((c["id"] for c in st["commands"]), default=0) + 1
    dur = int(seg["end"] - ts) if ts and seg.get("end") else None
    st["commands"].append({"id": cid, "cmd": cmd, "prog": prog_of(cmd), "ts": stamp, "dur": dur,
                           "rc": seg.get("rc"), "phase": phase, "file": file_rel,
                           "hosts": list(hosts), "via": actor(seg.get("via"))})
    if seg.get("lines"):
        st["commands"][-1]["lines"] = seg["lines"]
    if seg.get("why"):
        st["commands"][-1]["why"] = seg["why"]
    if seg.get("techniques"):                   # ATT&CK ids the tester (or PeTe) tagged the step with
        st["commands"][-1]["techniques"] = list(seg["techniques"])
    if seg.get("marked") is False:              # guessed from a prompt line: output could fake it
        st["commands"][-1]["unverified"] = True
    return cid

def clean_why(text):
    """The reason given with 'shot --why': one line, at most 200 characters, your own
    secrets scrubbed. '' when none was given."""
    return redact_text(" ".join(str(text or "").split()))[0][:200]

_CMD_INDEX = [None, 0, {}]                  # the commands list, its length, {id: command}

def cmd_by_id(st, cid):
    """A recorded command by its id. The index is rebuilt when the list is another one or
    has grown, and holds on to the list, so a list made later can never pass for it."""
    cs = st.get("commands", [])
    if _CMD_INDEX[0] is not cs or _CMD_INDEX[1] != len(cs):
        _CMD_INDEX[:] = [cs, len(cs), {c["id"]: c for c in cs}]
    return _CMD_INDEX[2].get(cid) if cid is not None else None

def src_str(st, cid, width=70):
    """'Found by' text: the command, when, and who ran it if it was not you."""
    c = cmd_by_id(st, cid) if cid else None
    if not c:
        return ""
    cmd = c["cmd"] if len(c["cmd"]) <= width else c["cmd"][:width - 1] + "…"
    return f"{cmd}  ({c['ts'][:16]}" + (f", by {c['via']}" if c.get("via") else "") + ")"

def apply_findings(d, st, F, ctx, scope, seg, phase, file_rel, n):
    """Merge one command's findings into state. Only what is in scope is kept; every
    item remembers the command that found it. Counts go into 'n'."""
    default = _canon(st, ctx["hosts"][0]) if ctx["hosts"] else (st.get("target") or "")
    cid = None
    def by():
        nonlocal cid
        if cid is None:
            cid = add_command(st, seg, phase, file_rel, ctx["hosts"], ctx["cmd"])
        return cid
    def keep(host):
        if not host:
            return False
        v = scope.verdict(host)
        if v in ("in", "none", "conflict"):
            return True
        if v in ("out", "unknown"):
            n["skipped"] += 1
        return False

    if ctx["cmd"] and ctx["hosts"]:
        by()                                   # a command against a target is worth recording
    for addr, name, os_ in F["hosts"]:
        if keep(addr):
            h = _ensure_host(st, addr, name)
            if os_ and not h.get("os"):
                h["os"] = os_[:40]
    for addr, port, proto, svc, ver in F["ports"]:
        addr = addr or default
        if not keep(addr):
            continue
        h = _ensure_host(st, _canon(st, addr))
        p = next((x for x in h["ports"] if x["port"] == port and x["proto"] == proto), None)
        if not p:
            h["ports"].append({"port": port, "proto": proto, "service": svc or "", "version": ver,
                               "by": by(), "added": _now()})
            n["ports"] += 1
        elif ver and len(ver) > len(p.get("version", "")):
            p.update({"service": svc or p["service"], "version": ver, "by": by()})
    names = []
    for name, ip in F["names"]:
        name = name.strip(".").lower()
        if not BARE_NAME.match(name) or name.rsplit(".", 1)[-1] in FILE_EXTS:
            continue
        ip = ip if ip and _ip_obj(ip) else None
        if ip:
            scope.learn(name, [ip])
        names.append((name, ip))
    # a name the scope cannot place yet may resolve into an in-scope range: ask DNS
    # before deciding (only when the scope has IPs or ranges)
    known = {x["name"] for x in st["names"]}
    for nm, ips in scope.lookup([nm for nm, ip in names if not ip and nm not in known
                                 and scope.verdict(nm) in ("unknown", "in")][:150], timeout=3.0).items():
        st["dns"][nm] = {"ips": ips, "ts": _now()}
    for name, ip in names:
        v = scope.verdict(name)
        if v == "none" and not (name.endswith(LAB_TLDS) or ctx["prog"] in SUBDOMAIN_TOOLS
                                or (scope.domain and name.endswith(scope.domain))):
            continue
        if v not in ("in", "none", "conflict"):
            if v in ("out", "unknown"):
                n["skipped"] += 1
            if v == "out" and scope.ips_of.get(name):
                # not a finding, but where an out-of-scope name points matters:
                # inside an in-scope range it makes that IP a conflict
                st["dns"][name] = {"ips": sorted(scope.ips_of[name]), "ts": _now()}
            continue
        ip = ip or next(iter(sorted(scope.ips_of.get(name, ()))), None)
        e = next((x for x in st["names"] if x["name"] == name), None)
        if not e:
            st["names"].append({"name": name, "ip": ip or "", "by": by(), "added": _now()})
            n["names"] += 1
        elif ip and not e.get("ip"):
            e["ip"] = ip
        if ip:
            h = _find_host(st, ip)
            if h and name not in h["aliases"] and name != h["ip"]:
                h["aliases"].append(name)
    for addr, url, status, note in F["web"]:
        host, _ = _url_host(url) if "://" in url else (addr or default, None)
        if not keep(host):
            continue
        url = _norm_url(url) if "://" in url else url
        host = _ensure_host(st, host)["ip"]
        w = next((x for x in st["web"] if x["host"] == host and x["url"] == url), None)
        if w:
            if status and not w.get("status"):
                w["status"] = status
            continue
        st["web"].append({"host": host, "url": url, "status": status, "note": note,
                          "by": by(), "added": _now()})
        n["web"] += 1
        path = urlsplit(url).path if "://" in url else url
        if INTERESTING.search(path) and (status is None or status < 500):
            wtype, hint = web_type(path)
            desc = f"web: {url} ({status or '?'})" + (f" - {hint}" if hint else "")
            if add_vector(d, st, desc, host=host, sig=f"web:{host}:{path}", ptype=wtype, by=by(),
                          url=url, excerpt=f"{status or ''} {url}"):
                n["vectors"] += 1
    for addr, vtype, desc, sig, excerpt, status, sev in F["vulns"]:
        host = _canon(st, addr) if addr else default
        if not keep(host):
            continue
        if add_vector(d, st, desc, host=host, status=status, sig=f"{sig}:{host}", ptype=vtype,
                      by=by(), excerpt=excerpt, url=ctx["url"] or "", sev=sev):
            n["vectors"] += 1
    _norm_creds(st)
    for c in F["creds"]:
        if "[REDACTED]" in c.get("user", "") or "[REDACTED]" in c.get("secret", ""):
            continue    # a redacted operator secret; never store
        c.setdefault("host", default); c.setdefault("src", file_rel)
        c.setdefault("added", _now())
        c["by"] = by()
        if add_cred(st, c):
            n["creds"] += 1
            log_event("cred", f"{cred_str(c)} [{c['kind']}] (from {file_rel})", d)
    st.setdefault("facts", {})
    for k, v in F["facts"].items():
        if v and not st["facts"].get(k):
            st["facts"][k] = v
            n["facts"] += 1
            log_event("fact", f"{k} = {v} (from {file_rel})", d)
    return cid

# What makes a command worth an auto-shot: it added one of these
FOUND = ("ports", "web", "names", "vectors", "creds", "facts")

def auto_shot(d, st, seg, out, phase, cid):
    """Keep a command that found something as evidence: its command line and output as
    text and as a terminal screenshot (write_termshot). Linked from the command record
    ('shot')."""
    ts = datetime.fromtimestamp(seg["ts"]) if seg.get("ts") else datetime.now()
    label = re.sub(r"[^A-Za-z0-9._-]", "-", prog_of(seg["cmd"]) or "cmd")[:16]
    ev = evidence_dir(d, phase)
    base = f"{d.name}_{ts:%Y-%m-%d_%H%M%S}_found-{label}"
    txt, k = ev / f"{base}.txt", 2
    while txt.exists():                       # two finds in the same second
        txt, k = ev / f"{base}-{k}.txt", k + 1
    txt.write_text(f"$ {redact_text(seg['cmd'])[0]}\n{out.strip(chr(10))}\n")
    via = actor(seg.get("via"))
    # drawn by a detached child, so the capture's prompt comes back at once and the lock is free
    shot = txt.with_suffix(".png" if term_font_file() or shutil.which(CFG.get("termshot_cmd", "termshot")) else ".svg")
    try:
        subprocess.Popen(shlex.split(_hook_bin()) + ["_termshot", str(txt), f"{d.name} · {label} · {ts:%Y-%m-%d %H:%M}",
                                                     f"by {via}" if via else "", "found something: kept by auto_shot"],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
    except OSError:
        shot = txt
    c = cmd_by_id(st, cid) if cid else None
    if c is not None:
        c["shot"] = rel(d, shot)
    log_event("shot", f"found: {seg['cmd']} -> {rel(d, shot)}", d, seg.get("via"))
    return rel(d, shot)

def new_counts():
    return {k: 0 for k in ("ports", "web", "names", "vectors", "creds", "facts", "skipped", "cmds", "blocked")}

def _marker_lines(raw, line0=0):
    """{B marker payload: [first, last]}: the lines of the recording a command spans,
    from the line it was typed on to the end of its output. 'line0' is the line the
    chunk starts on. Markers, redaction and decoding never add or drop a newline, so
    these are also the lines of the saved recording."""
    out, ln, pos, cur = {}, line0, 0, None
    for m in _MARK_RE.finditer(raw):
        ln += raw.count("\n", pos, m.start())
        pos = m.start()
        if m.group(1) == "B":                     # printed at the start of the first output line
            cur = m.group(2)
            out[cur] = [max(0, ln - 1), ln]
        elif cur:                                 # E: right after the output, before the prompt
            at_col0 = m.start() == 0 or raw[m.start() - 1] == "\n"
            out[cur][1] = max(out[cur][0], ln - 1 if at_col0 else ln)
            cur = None
    return out

def ingest_recording(d, st, raw, phase, file_rel, quiet=False, via=None, line0=0, autoshot=False, why="",
                     key=None):
    """Parse a recording (or any tool output): redact, drop pentrail's own output,
    split into commands, read each one, and merge what is in scope into state.
    'via' credits its commands to someone other than you (see actor()); 'line0' is
    where 'raw' starts in the recording file. With 'autoshot' (a live capture) and
    the auto_shot setting on, every command that found something is kept as a shot;
    their files are in the returned counts as n['shots']. 'key' is the capture's key:
    only markers signed with it count (see trusted_markers)."""
    raw = trusted_markers(raw, key)
    spans = _marker_lines(raw, line0)
    text = _strip_capture_echo(raw, key)
    text, nred = redact_text(text)
    if nred and not quiet:
        warn(f"Redacted {nred} token(s) matching your redact list (not parsed, not stored).")
    scope = Scope(d, st)
    env = project_env(d)
    n = new_counts()
    n["shots"] = []
    shots = autoshot and cfg_on("auto_shot")
    for seg in split_segments(text):
        typed = seg.get("typed")
        if typed and re.match(r"^\s*(pentrail|exit|clear|cd|ls|ll|pwd)\b", typed):
            continue
        values = dict(env, **seg.get("values", {}))
        seg["cmd"] = expand_vars(typed, values).strip() if typed else None
        if via:
            seg["via"] = via
        if why:
            seg["why"] = why
        if seg.get("mark") in spans:
            seg["lines"] = spans[seg["mark"]]
        if seg["cmd"] and seg["cmd"].startswith("scope-ok "):
            seg["cmd"] = seg["cmd"][9:]
        out = seg["out"] if seg.get("clean") else clean_terminal(seg["out"])
        ctx = _cmd_context(seg["cmd"], scope)
        if seg["cmd"]:
            n["cmds"] += 1
        before = [n[k] for k in FOUND]
        cid = apply_findings(d, st, analyze(out, ctx), ctx, scope, seg, phase, file_rel, n)
        if shots and seg["cmd"] and [n[k] for k in FOUND] != before:
            n["shots"].append(auto_shot(d, st, seg, out, phase, cid))
    save_state(d, st)
    return n

def report_counts(n, where="", quiet=False):
    bits = [f"{n[k]} {label}" for k, label in (("ports", "port(s)"), ("web", "web path(s)"),
            ("names", "hostname(s)"), ("vectors", "lead(s)"), ("creds", "credential(s)"),
            ("facts", "fact(s)")) if n[k]]
    if quiet:
        return bits
    if bits:
        print(f"\n{G}{SYM['new']} New:{N} " + ", ".join(bits) + (f"  {DIM}{_u('→', '->')} {where}{N}" if where else ""))
    else:
        info("Nothing new - everything was already logged." if n["cmds"] else "No leads parsed.")
    if n["skipped"]:
        print(f"{DIM}    {n['skipped']} item(s) outside the scope were not logged{N}")
    return bits

@with_lock
def cmd_ingest(args):
    d = require_engagement()
    f = Path(args.file)
    if not f.is_file():
        die(f"File not found: {f}")
    st = load_state(d)
    log_event("ingest", f"parsed {f.name}")
    n = ingest_file(d, st, f)
    report_counts(n, "1-enum/enum.md")

def ingest_file(d, st, f, quiet=False):
    """A saved tool output. nmap files carry their own command line ('as: nmap ...'),
    which becomes the 'Found by' command; anything else is credited to the file."""
    text = trusted_markers(f.read_text(errors="replace"), "")   # a file's markers are never ours
    ts, cmd = f.stat().st_mtime, f"(file) {rel(d, f)}"
    m = re.match(r"# Nmap \S+ scan initiated (.+?) as: (.+)$", text.lstrip().split("\n", 1)[0])
    if m and prog_of(m.group(2)) == "nmap":     # nmap's own header, not a line a page put there
        cmd = m.group(2).strip()
        try:
            ts = datetime.strptime(m.group(1).strip(), "%a %b %d %H:%M:%S %Y").timestamp()
        except ValueError:
            pass
    if text.lstrip().startswith("<?xml") and "<nmaprun" in text:
        text = _nmap_xml_as_text(text)
    seg = {"typed": cmd, "ts": ts, "cwd": None, "values": {}, "rc": None, "end": None,
           "out": text, "marked": True}
    scope, n = Scope(d, st), new_counts()
    seg["cmd"] = cmd
    ctx = _cmd_context(cmd if not cmd.startswith("(file)") else "", scope)
    ctx["cmd"] = cmd
    apply_findings(d, st, analyze(clean_terminal(text), ctx), ctx, scope, seg,
                   st.get("phase", "enum"), rel(d, f), n)
    st["ingested"][rel(d, f)] = f.stat().st_mtime
    save_state(d, st)
    return n

def _nmap_xml_as_text(xml_text):
    """nmap -oX -> the normal-output lines the parser reads."""
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return xml_text
    out = []
    for h in root.iter("host"):
        addr = next((a.get("addr") for a in h.iter("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if not addr:
            continue
        name = next((n.get("name") for n in h.iter("hostname")), None)
        out.append(f"Nmap scan report for {name} ({addr})" if name else f"Nmap scan report for {addr}")
        for p in h.iter("port"):
            st_ = p.find("state")
            if st_ is None or st_.get("state") != "open":
                continue
            s = p.find("service")
            svc = s.get("name", "unknown") if s is not None else "unknown"
            ver = " ".join(x for x in ((s.get("product") if s is not None else ""),
                                       (s.get("version") if s is not None else "")) if x)
            out.append(f"{p.get('portid')}/{p.get('protocol')} open {svc} {ver}".rstrip())
    return "\n".join(out)

def auto_ingest_scans(d, st, quiet=True):
    """Read new or changed files in 1-enum/scans/ (and the old scans/)."""
    total = new_counts()
    for sd in scan_dirs(d):
        for f in sorted(sd.iterdir()):
            if not f.is_file() or f.suffix in (".png", ".jpg", ".svg"):
                continue
            key = rel(d, f)
            if st["ingested"].get(key) == f.stat().st_mtime:
                continue
            n = ingest_file(d, st, f, quiet=True)
            for k in total:
                total[k] += n[k]
            if not quiet:
                info(f"read {key}")
    return total

# ----------------------------------------------------------------------------- capture
def _read_marker():
    try:
        return json.loads(CAPTURE_MARKER.read_text())
    except (OSError, json.JSONDecodeError):
        return None

def _write_marker(m):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    CAPTURE_MARKER.write_text(json.dumps(m))

# Shell hooks loaded by the capture shell. They print the B/E markers around each
# command and, before it runs, ask 'pentrail _hook check' whether every host in it
# is in scope; a blocked command never runs. 'scope-ok <cmd>' runs one anyway (logged).
_PREFILTER = r"[0-9]\.[0-9]|[A-Za-z0-9_-]\.[A-Za-z]|\$|@|://"

ZSH_HOOK = r"""
# pentrail capture hook (zsh) - generated by pentrail, rewritten on every capture
zmodload zsh/datetime 2>/dev/null
typeset -ga __pt_bin __pt_v
__pt_bin=(@BIN@)
typeset -g __pt_on=0 __pt_seen=0 __pt_t0=0
__pt_collect() {
  emulate -L zsh
  local b=$1 v
  __pt_v=()
  while [[ $b =~ '\$\{?([A-Za-z_][A-Za-z0-9_]*)' ]]; do
    v=$match[1]
    (( ${+parameters[$v]} )) && __pt_v+=("$v=${(P)v}")
    b=${b[$MEND+1,-1]}
  done
}
__pt_accept() {
  emulate -L zsh
  setopt extendedglob
  local line=$BUFFER out rc=0
  if [[ $line =~ '@PRE@' && ${line##[[:space:]]#} != pentrail(|[[:space:]]*) ]]; then
    __pt_collect "$line"
    out=$("${__pt_bin[@]}" _hook check -- "$line" "${__pt_v[@]}" 2>/dev/null); rc=$?
    [[ -n $out ]] && { zle -I; print -r -- "$out" }
    if (( rc == 3 )); then        # blocked: keep it in history (arrow up to edit), run nothing
      print -s -- "$line"
      BUFFER=""
      zle .accept-line
      return 0
    fi
  fi
  zle __pt_orig_accept_line -- "$@"
}
__pt_preexec() {
  emulate -L zsh
  __pt_on=1; __pt_t0=${EPOCHSECONDS:-0}
  [[ $1 =~ '@PRE@' ]] && __pt_seen=1 || __pt_seen=0
  __pt_collect "$1"
  local enc
  enc=$(print -rn -- "$__pt_t0"$'\x1f'"$PWD"$'\x1f'"$1"${__pt_v:+$'\x1f'}"${(pj:\x1f:)__pt_v}" | base64 -w0 2>/dev/null)
  print -rn -- $'\e_pentrail:@KEY@:B:'"$enc"$'\e\\'
}
__pt_precmd() {
  local rc=$?
  (( __pt_on )) || return 0
  __pt_on=0
  print -rn -- $'\e_pentrail:@KEY@:E:'"$rc:${EPOCHSECONDS:-0}"$'\e\\'
  if (( __pt_seen || ${EPOCHSECONDS:-0} - __pt_t0 >= 10 )); then
    "${__pt_bin[@]}" _hook end
  fi
}
scope-ok() { PENTRAIL_SCOPE_OK=1 "$@" }
zle -A accept-line __pt_orig_accept_line 2>/dev/null || zle -A .accept-line __pt_orig_accept_line
zle -N accept-line __pt_accept
typeset -ga precmd_functions preexec_functions
precmd_functions=(__pt_precmd ${precmd_functions:#__pt_precmd})
preexec_functions=(${preexec_functions:#__pt_preexec} __pt_preexec)
"""

BASH_HOOK = r"""
# pentrail capture hook (bash) - generated by pentrail, rewritten on every capture
[ -r ~/.bashrc ] && . ~/.bashrc
__pt_bin=(@BIN@)
__pt_on=0; __pt_armed=0; __pt_block=0; __pt_seen=0; __pt_t0=0; __pt_hist=''
__pt_v=()
__pt_collect() {
  local b=$1 v re='\$\{?([A-Za-z_][A-Za-z0-9_]*)'
  __pt_v=()
  while [[ $b =~ $re ]]; do
    v=${BASH_REMATCH[1]}
    [[ -n ${!v+x} ]] && __pt_v+=("$v=${!v}")
    b=${b#*"${BASH_REMATCH[0]}"}
  done
}
__pt_end() {
  local rc=$?
  __pt_armed=0
  if [ "$__pt_on" = 1 ]; then
    __pt_on=0
    printf '\033_pentrail:@KEY@:E:%s:%s\033\\' "$rc" "${EPOCHSECONDS:-0}"
    if [ "$__pt_seen" = 1 ] || [ $(( ${EPOCHSECONDS:-0} - __pt_t0 )) -ge 10 ]; then
      "${__pt_bin[@]}" _hook end
    fi
  fi
  __pt_block=0
  return $rc
}
__pt_arm() { __pt_hist=$(HISTTIMEFORMAT= builtin history 1); __pt_armed=1; }
__pt_debug() {
  [ -n "${COMP_LINE-}" ] && return 0
  case ${FUNCNAME[1]-} in __pt_*) return 0;; esac
  case $BASH_COMMAND in __pt_end*|__pt_arm*) return 0;; esac
  [ "$__pt_block" = 1 ] && return 1
  [ "$__pt_armed" = 1 ] || return 0
  __pt_armed=0
  local line h re='^[[:space:]]*[0-9]+\*?[[:space:]]+(.*)$' pre='@PRE@' out rc enc
  h=$(HISTTIMEFORMAT= builtin history 1)
  if [ "$h" != "$__pt_hist" ] && [[ $h =~ $re ]]; then line=${BASH_REMATCH[1]}; else line=$BASH_COMMAND; fi
  __pt_seen=0
  __pt_collect "$line"
  if [[ $line =~ $pre ]]; then
    __pt_seen=1
    case $line in
      pentrail|pentrail\ *) ;;
      *) out=$("${__pt_bin[@]}" _hook check -- "$line" "${__pt_v[@]}" 2>/dev/null); rc=$?
         [ -n "$out" ] && printf '%s\n' "$out"
         if [ "$rc" = 3 ]; then __pt_block=1; return 1; fi ;;
    esac
  fi
  __pt_t0=${EPOCHSECONDS:-0}
  enc=$( { printf '%s\037%s\037%s' "$__pt_t0" "$PWD" "$line"; for v in "${__pt_v[@]}"; do printf '\037%s' "$v"; done; } | base64 -w0)
  printf '\033_pentrail:@KEY@:B:%s\033\\' "$enc"
  __pt_on=1
  return 0
}
scope-ok() { PENTRAIL_SCOPE_OK=1 "$@"; }
PROMPT_COMMAND="__pt_end${PROMPT_COMMAND:+;$PROMPT_COMMAND};__pt_arm"
shopt -s extdebug
trap '__pt_debug' DEBUG
"""

# The loader in the first lines of this file: as the first statement it is also __doc__.
_BOOT_HEAD, _BOOT_TAIL = "execpython3-I-S-c", "$0$@"

def _loader():
    doc = __doc__ or ""
    return doc[len(_BOOT_HEAD):-len(_BOOT_TAIL)] if doc.startswith(_BOOT_HEAD) and doc.endswith(_BOOT_TAIL) else None

def _hook_bin():
    """How the capture shell runs pentrail: this interpreter, isolated, through the loader
    at the top of this file (so each command starts from the compiled cache)."""
    boot = _loader()
    return " ".join(shlex.quote(x) for x in (sys.executable, "-I", "-S", *(("-c", boot) if boot else ()),
                                             str(Path(__file__).resolve())))

def capture_shell(env, plain=False, key=""):
    """(extra 'script' args, env) to start the user's shell with the hook loaded, its
    markers signed with the capture's key. zsh and bash get the hook; other shells (or
    --plain) record without it."""
    shell = env.get("SHELL") or "/bin/sh"
    name = os.path.basename(shell)
    if plain or name not in ("zsh", "bash"):
        return [], env, False
    HOOK_DIR.mkdir(parents=True, exist_ok=True)
    body = (ZSH_HOOK if name == "zsh" else BASH_HOOK).replace("@BIN@", _hook_bin()).replace("@PRE@", _PREFILTER) \
        .replace("@KEY@", key)
    if name == "zsh":
        zd = HOOK_DIR / "zsh"
        zd.mkdir(exist_ok=True)
        # load the user's own zsh files first: restore their ZDOTDIR, source, then hook
        (zd / ".zshenv").write_text(
            '__pt_hookdir=$ZDOTDIR\nZDOTDIR=${PENTRAIL_ZDOTDIR:-$HOME}\n'
            '[[ -r $ZDOTDIR/.zshenv ]] && source $ZDOTDIR/.zshenv\n'
            '__pt_userdot=$ZDOTDIR\nZDOTDIR=$__pt_hookdir\n')
        (zd / ".zprofile").write_text('[[ -r $__pt_userdot/.zprofile ]] && source $__pt_userdot/.zprofile\n')
        (zd / ".zshrc").write_text('ZDOTDIR=$__pt_userdot\n[[ -r $ZDOTDIR/.zshrc ]] && source $ZDOTDIR/.zshrc\n' + body)
        env = dict(env, PENTRAIL_ZDOTDIR=os.environ.get("ZDOTDIR", str(HOME)), ZDOTDIR=str(zd))
        return [], env, True
    rc = HOOK_DIR / "bashrc"
    rc.write_text(body)
    return ["-c", f"exec {shlex.quote(shell)} --rcfile {shlex.quote(str(rc))} -i"], env, True

def capture_catchup(quiet=True, wait=False):
    """Read the running capture's recording up to the last finished command and
    record what is new. Called after each command by the shell hook, and before
    any pentrail command run inside the capture, so lookups are current."""
    m = _read_marker()
    if not m or not process_alive(m.get("pid")):
        return None
    f, d, key = Path(m["file"]), Path(m["eng"]), m.get("key")
    tag = _end_tag(key)
    data = b""
    for _ in range(25 if wait else 1):          # the E marker may still be in flight
        try:
            data = f.read_bytes()
        except OSError:
            return None
        if data.rfind(tag) >= int(m.get("parsed", 0)):
            break
        time.sleep(0.02)
    with locked(d):
        m = _read_marker()                      # fresh: another catch-up may have read on
        if not m or str(Path(m.get("file", ""))) != str(f):
            return None
        start = int(m.get("parsed", 0))
        last = data.rfind(tag)
        close = data.find(b"\x1b\\", last) if last >= start else -1
        if close < 0:
            return None
        end = close + 2
        m["parsed"] = end
        _write_marker(m)
        st = load_state(d)
        return ingest_recording(d, st, data[start:end].decode("utf-8", "replace"),
                                m.get("phase", "enum"), rel(d, f), quiet=True,
                                line0=data.count(b"\n", 0, start), autoshot=True, key=key), d

CATCHUP_GRACE = 1.5     # seconds the shell hook gets to read a finished command itself

def _watch_capture(proc, f, key, poll=0.5, grace=CATCHUP_GRACE):
    """While the capture shell runs: read every finished command within a few seconds,
    also the ones the shell hook leaves alone (no host, '$', '@' or URL on the command
    line and done in under 10 s). The hook gets the first go, so you still see its
    'New:' line; this process stays silent, it shares your terminal with the shell.
    Without it such commands waited for the next command with a host in it, or for exit,
    and an assistant in another terminal could not see them yet."""
    tag = _end_tag(key)
    due = None                                  # (parsed offset, when an unread end marker was first seen)
    seen_to, pending = 0, None                  # how far the file was read; offset of the newest unread end marker
    while proc.poll() is None:
        time.sleep(poll)
        m = _read_marker()
        if not m or m.get("pid") != proc.pid:
            continue
        start = int(m.get("parsed", 0))
        frm = max(start, seen_to - len(tag))    # only what is new (a long scan's output is read once)
        try:
            with open(f, "rb") as fh:
                fh.seek(frm)
                chunk = fh.read()
        except OSError:
            continue
        seen_to = frm + len(chunk)
        last = chunk.rfind(tag)
        if last >= 0:
            pending = frm + last
        if pending is None or pending < start:  # nothing unread, or the hook read it already
            pending, due = None, None
            continue
        if not due or due[0] != start:
            due = (start, time.monotonic())
            continue
        if time.monotonic() - due[1] < grace:
            continue
        try:
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                capture_catchup(quiet=True)
        except Exception:                       # never let a parse error end your capture
            pass
        due = None

def hook_main(argv):
    """Entry point for the capture shell hook ('pentrail _hook check|end')."""
    if not argv:
        return 0
    if argv[0] == "check":
        rest = argv[1:]
        if rest and rest[0] == "--":
            rest = rest[1:]
        if not rest:
            return 0
        line, values = rest[0], dict(a.split("=", 1) for a in rest[1:] if "=" in a)
        d = current_dir()
        if not d:
            return 0
        allowed, msgs = scope_gate(d, load_state(d), line, values, os.getcwd())
        if msgs:
            col = "\033[31m" if not allowed else "\033[33m"
            print(cap_begin() + "\n".join(f"{col}[pentrail]\033[0m {m}" for m in msgs) + cap_end())
        return 0 if allowed else 3
    if argv[0] == "end":
        res = capture_catchup(quiet=True, wait=True)
        if res:
            n, d = res
            bits = report_counts(n, quiet=True)
            if bits:
                print(f"\033[2m{SYM['new']} pentrail: {', '.join(bits)} {_u('→', '->')} docs updated\033[0m")
            for s in n.get("shots", []):
                print(f"\033[35m{SYM['shot']}\033[0m\033[2m evidence: {s}\033[0m")
        return 0
    return 0

def cmd_capture(args):
    d = require_engagement()
    if not shutil.which("script"):
        die("'script' missing (sudo apt install bsdutils)")
    inside = os.environ.get("PENTRAIL_CAPTURE")
    if inside:
        die(f"You're inside capture '{inside}'. Type 'exit' to close it, then run "
            f"'pentrail capture {args.label or ''}'.".rstrip())
    with locked(d):
        st = load_state(d)
        phase = phase_of(args.label) if args.label else None
        if phase and phase != st.get("phase"):
            st["phase"] = phase
            save_state(d, st)
            log_event("phase", phase)
    phase = phase or st.get("phase", "enum")
    lbl = re.sub(r"[^A-Za-z0-9._-]", "-", args.label) if args.label else phase

    # A capture running in another shell/tab: close it so this one replaces it.
    m = _read_marker()
    if m and process_alive(m.get("pid")):
        info(f"Closing previous capture '{m.get('label')}' (pid {m['pid']}) ...")
        try:
            os.kill(m["pid"], signal.SIGTERM)
        except ProcessLookupError:
            pass
        except PermissionError:
            warn("A capture from another user owns that pid; leaving it alone.")
        for _ in range(12):
            if not process_alive(m["pid"]):
                break
            time.sleep(0.5)

    f = evidence_dir(d, phase) / f"{d.name}_{datetime.now():%Y-%m-%d_%H%M%S}_{lbl}.log"
    key = os.urandom(8).hex()                   # signs this capture's markers (see trusted_markers)
    env = dict(os.environ, PENTRAIL_CAPTURE=lbl, **project_env(d), **{CAPTURE_KEY_ENV: key})
    extra, env, hooked = capture_shell(env, getattr(args, "plain", False), key)
    scope = Scope(d, st)
    guard = getattr(args, "guard", None) or guard_mode()
    rows = [f"{DIM}file {N}  {rel(d, f)}"]
    if hooked and scope.defined:
        rows += [f"{DIM}guard{N}  {guard}: {GUARD_TEXT[guard]}" + (" (this capture)" if getattr(args, "guard", None) else ""),
                 f"{DIM}scope{N}  {scope.summary()}"]
    elif hooked:
        rows.append(f"{DIM}scope{N}  {Y}no scope set{N}: nothing is blocked (pentrail scope add <host>)")
    else:
        rows.append(f"{DIM}mode {N}  {Y}plain recording{N}: no scope guard, no per-command tracking "
                    f"({'--plain' if getattr(args, 'plain', False) else 'needs bash or zsh'})")
    rows.append(f"{DIM}shots{N}  " + (f"{M}{SYM['shot']}{N} auto-shot on: a command that finds something is kept as a screenshot"
                                      if hooked and cfg_on("auto_shot") else
                                      f"pentrail shot --last keeps what you just ran {DIM}(automatic: pentrail config auto_shot on){N}"))
    rows.append(f"{DIM}done {N}  type 'exit'  {DIM}{SYM['dot']} $TARGET is set {SYM['dot']} guard: pentrail scope guard strict|warn|off{N}")
    box(f"{R}{_u('●', '*')}{N}{BOLD} REC  {lbl}{N} {DIM}phase {phase}{N}", rows, R)
    log_event("capture", f"started {lbl} ({rel(d, f)})")
    started = _now()

    sys.stdout.flush()
    proc = subprocess.Popen(["script", "-q", "-f", *extra, str(f)], env=env)
    _write_marker({"pid": proc.pid, "label": lbl, "file": str(f), "eng": str(d),
                   "phase": phase, "parsed": 0, "guard": getattr(args, "guard", None),
                   "by": actor(), "key": key})
    try:
        if hooked:
            _watch_capture(proc, f, key)
    finally:
        proc.wait()
    with locked(d):                             # no catch-up may run while this one ends
        m2 = _read_marker() or {}
        start = int(m2.get("parsed", 0)) if m2.get("pid") == proc.pid else 0
        if m2.get("pid") == proc.pid:
            CAPTURE_MARKER.unlink(missing_ok=True)

        data = f.read_bytes() if f.exists() else b""
        if hooked and f"\x1b_pentrail:{key}:B:".encode() not in data and data.count(b"\n") > 4:
            warn("The capture hook did not load in your shell: no scope guard, and the commands were "
                 "read only now, at exit. Check that your ~/.zshrc or ~/.bashrc does not exec another "
                 "shell or reset its hooks; 'pentrail capture --plain' records without the hook.")
        tail = data[start:].decode("utf-8", "replace")
        # the saved evidence: your own secrets scrubbed, invisible markers removed
        raw = data.decode("utf-8", "replace")
        clean, nred = redact_text(raw)
        saved = strip_markers(clean)
        if saved != raw:
            f.write_text(saved)
        if nred:
            warn(f"Scrubbed {nred} of your own secret(s) from {f.name} before saving.")
        ok(f"Recording saved: {rel(d, f)}")
        st = load_state(d)
        log_event("capture", f"ended {lbl} ({rel(d, f)})")
        n = ingest_recording(d, st, tail, phase, rel(d, f), line0=data.count(b"\n", 0, start), autoshot=True,
                             key=key if hooked else "")
        auto_ingest_scans(d, st)
    mine = [c for c in st["commands"] if c.get("file") == rel(d, f)]
    blocked = sum(1 for l in _read(d / "logbook.md").splitlines()
                  if "`scope   ` blocked" in l and l[2:21] >= started)
    shots = [c["shot"] for c in mine if c.get("shot")]
    info(f"{len(mine)} command(s) on targets recorded" + (f", {blocked} blocked by the scope guard" if blocked else ""))
    if shots:
        print(f"{M}{SYM['shot']}{N} {len(shots)} auto-shot(s) of commands that found something, in "
              f"{os.path.dirname(shots[0])}/")
    report_counts(n, f"{PHASE_DIRS['enum']}/enum.md")

def _shot_save(d, label, display, source, phase, cmd=None, by="", quiet=False, why="", marks=(), techniques=()):
    """Save the output as text and as a terminal screenshot (SVG and PNG, see
    write_termshot), log it, redact, and parse for leads. Shared by 'shot <cmd>' and
    'shot --last'. 'by' is who ran it, 'why' the reason it gave (the caption), marks the
    lines to highlight; quiet prints only 'Saved:' and the summary."""
    ts = datetime.now()
    label = re.sub(r"[^A-Za-z0-9._-]", "-", label or "shot")[:24]
    base = f"{d.name}_{ts:%Y-%m-%d_%H%M%S}_{label}"
    ev = evidence_dir(d, phase)
    txt = ev / f"{base}.txt"
    display, nred = redact_text(strip_markers(display))
    if nred and not quiet:
        warn(f"Redacted {nred} of your own secret(s) from the shot.")
    txt.write_text(display)
    pic = write_termshot(txt, f"{d.name} · {label} · {ts:%Y-%m-%d %H:%M}", f"by {by}" if by else "",
                         f"why: {why}" if why else "", marks)
    if pic is None or pic.suffix != ".png":          # no console font: termshot, when it is there
        renderer = CFG.get("termshot_cmd", "termshot")
        if shutil.which(renderer):
            try:
                subprocess.run([renderer, "-f", str(txt.with_suffix(".png")), "--", "cat", str(txt)],
                               capture_output=True, text=True, timeout=60)
            except (OSError, subprocess.TimeoutExpired):
                pass
            if txt.with_suffix(".png").exists():
                pic = txt.with_suffix(".png")
        elif not quiet:
            info("No PNG: that needs a console font (sudo apt install console-setup-linux) or termshot. "
                 "The SVG and the text are saved.")
    kept = pic or txt
    log_event("shot", f"{source} -> {rel(d, kept)}" + (f"  why: {why}" if why else ""), d, by)
    ok(f"Saved: {rel(d, kept)}" + ("" if kept == txt else f"  {DIM}(and .txt"
                                    + (", .svg" if kept.suffix == ".png" and kept.with_suffix(".svg").exists() else "")
                                    + f"){N}"))
    with locked(d):
        st = load_state(d)
        if cmd:
            seg = {"typed": cmd, "cmd": cmd, "ts": ts.timestamp(), "values": {}, "rc": None,
                   "end": None, "out": display, "marked": True, "via": by, "why": why,
                   "techniques": list(techniques)}
            scope, n = Scope(d, st), new_counts()
            ctx = _cmd_context(cmd, scope)
            apply_findings(d, st, analyze(clean_terminal(display), ctx), ctx, scope, seg, phase,
                           rel(d, kept), n)
            save_state(d, st)
        else:
            n = ingest_recording(d, st, display, phase, rel(d, kept), quiet=True, via=by, why=why)
    report_counts(n)

def _shot_last(d, args, quiet=False, by="", why="", marks=(), techniques=()):
    """Screenshot recent output of the active capture (the task you just ran)."""
    m = _read_marker()
    if not (m and process_alive(m.get("pid"))):
        die("'shot --last' screenshots recent output during a capture. Start 'pentrail "
            "capture' first, or use 'pentrail shot <command>'. (A tool cannot read your "
            "terminal scrollback on its own, so there must be a capture recording it.)")
    cap = Path(m["file"])
    data = strip_markers(cap.read_text(errors="replace")) if cap.exists() else ""
    if args.last and args.last > 0:
        chunk = "\n".join(data.splitlines()[-args.last:])
    else:                                   # everything since the previous screenshot
        chunk = data[m.get("shot_offset", 0):]
    lines = chunk.splitlines()
    while lines and re.search(r"pentrail\s+shot", lines[-1]):   # drop this invocation
        lines.pop()
    chunk = "\n".join(lines).strip("\n")
    if not chunk.strip():
        die("Nothing new in the capture to screenshot yet.")
    with locked(d):                         # keep what a catch-up wrote to the marker meanwhile
        fresh = _read_marker() or m
        fresh["shot_offset"] = len(data)    # next --last starts here
        _write_marker(fresh)
    _shot_save(d, args.label or m.get("label", "snap"), chunk,
               f"capture {m.get('label', '')} tail", m.get("phase", "enum"), by=by, quiet=quiet, why=why,
               marks=marks, techniques=techniques)

def _shot_redraw(d, ref, marks, quiet=False, by=""):
    """Draw the screenshot of a recorded command again, with the lines that matter marked
    now that its output is known. Its text evidence is not touched."""
    try:
        cid = int(str(ref).lstrip("#"))
    except ValueError:
        die("Usage: pentrail shot --redraw <command id> --mark <pattern> [--ok ...] [--dim ...]")
    with locked(d):
        st = load_state(d)
        c = cmd_by_id(st, cid) or die(f"No command #{cid} (see 'pentrail trace')")
        txt = next((d / x for x in (c.get("shot"), c.get("file"))
                    if x and "/evidence/" in "/" + x and Path(x).suffix in (".png", ".svg", ".txt")
                    and (d / x).with_suffix(".txt").is_file()), None)
        if txt is None:
            die(f"#{cid} has no screenshot to draw again: 'shot' and auto-shots keep one. A command from a "
                "capture recording: 'pentrail shot --last' while the capture runs.")
        txt = txt.with_suffix(".txt")
        m = re.search(r"_(\d{4}-\d\d-\d\d)_(\d\d)(\d\d)\d\d_(.+)$", txt.stem)
        title = f"{d.name} · {m.group(4)} · {m.group(1)} {m.group(2)}:{m.group(3)}" if m else d.name
        who = _who(c)
        pic = write_termshot(txt, title, "" if who == "you" else f"by {who}",
                             f"why: {c['why']}" if c.get("why") else "", marks)
        if pic and c.get("file") == rel(d, txt):
            c["file"] = rel(d, pic)
            save_state(d, st)
    if not pic:
        sys.exit(1)
    log_event("shot", f"redrew #{cid}: {rel(d, pic)}"
              + (f"  marks: {', '.join(f'{k} {rx.pattern}' for k, rx in marks)}" if marks else ""), d, by)
    ok(f"Redrawn: {rel(d, pic)}")

def cmd_shot(args):
    """Terminal screenshot as evidence: run a command and shoot its output, or
    shoot the recent output of an active capture with --last. -q keeps it to
    'Saved:' and the summary and exits with the tool's own exit code; exit 3 is
    kept for 'blocked by the scope guard'."""
    d = require_engagement()
    quiet, by = getattr(args, "quiet", False), actor(getattr(args, "by", None))
    why = clean_why(getattr(args, "why", ""))
    techs, bad = norm_techniques(getattr(args, "technique", None))
    for b in bad:
        warn(f"Ignoring technique {b!r}: not an ATT&CK id (e.g. T1046 or T1021.002).")
    marks = []
    for kind in ("mark", "ok", "dim"):                    # red, green, grey in the screenshot
        for pattern in getattr(args, kind, None) or ():
            try:
                marks.append((kind, re.compile(pattern, re.I)))
            except re.error as e:
                die(f"--{kind} {pattern!r} is not a valid pattern: {e}")
    if getattr(args, "redraw", None):
        return _shot_redraw(d, args.redraw, marks, quiet, by)
    if getattr(args, "last", None) is not None:
        return _shot_last(d, args, quiet, by, why, marks, techs)
    cmd = list(args.command or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        die("Usage: pentrail shot [-q] [--by name] [-l label] <command ...>   |   pentrail shot --last [lines]")
    st = load_state(d)
    line = " ".join(shlex.quote(c) for c in cmd)
    allowed, msgs = scope_gate(d, st, line, cwd=os.getcwd(), by=by)
    for m in msgs:
        if not allowed:
            err(m)
        elif quiet:                      # scope news is never swallowed, but keeps off stdout
            print(f"{Y}{SYM['warn']}{N} {m}", file=sys.stderr)
        else:
            warn(m)
    if not allowed:
        sys.exit(3)
    rule, val = pete_rule_for(line, pete_rules(d)) if by else (None, None)
    if by and touches_secret_store(d, cmd, os.getcwd()):
        log_event("scope", f"blocked: {line}  [reads the credential store, as {by}]", d, by)
        err(f"BLOCKED: this reads state.json, loot/ or the browser profile, where credentials and tokens are "
            f"kept, and it runs as {by}. Use {{{{jwt}}}} or {{{{cookie}}}} to use a token without seeing it.")
        sys.exit(3)
    if by and os.path.basename(cmd[0]) == "pentrail" and _GUARD_CMDS.match(" ".join(cmd[1:])):
        log_event("scope", f"blocked: {line}  [changes PeTe's guardrails, as {by}]", d, by)
        err(f"BLOCKED: this changes the scope, the guard, the PeTe rules or PeTe itself, and it runs as {by}. "
            "That is the tester's to run.")
        sys.exit(3)
    if val == "deny":
        # the guardrail hook stops this before PeTe runs it; this stops it when a script or a
        # runbook started by an assistant gets here another way
        log_event("scope", f"blocked: {line}  [PeTe rule {rule}: deny]", d, by)
        err(f"BLOCKED: {rule} is 'deny' in the PeTe rules (0-scope/scope.md), and this runs as {by}, "
            "not as you. Not run.")
        sys.exit(3)
    filled = {}
    if TOKEN_PLACEHOLDER.search(line):                    # a token, filled in only for the run itself
        hosts = [t["host"] for t in hosts_in_command(line) if not t["excluded"] and not t["header"]]
        cmd, filled = fill_tokens(d, st, cmd, next(iter(hosts), st.get("target", "")))
    if not quiet:
        info(f"Running: {line}")
    env = dict(os.environ, FORCE_COLOR="1", CLICOLOR_FORCE="1")
    _exit_on_sigterm()                   # panic: subprocess.run then kills the tool instead of orphaning it
    _running_mark(d, {"cmd": redact_text(line)[0], "via": by, "since": _now(),
                      "source": "shot", "label": args.label or cmd[0]})
    try:                                 # 'seen' and 'trace' show it as running meanwhile
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", env=env)
        except FileNotFoundError:
            die(f"Command not found: {cmd[0]}")
        except OSError as e:
            die(f"Could not run {cmd[0]}: {e}")
        raw = (proc.stdout or "") + (proc.stderr or "")
        for secret, placeholder in filled.items():      # echoed back (curl -v, an API): the placeholder again
            raw = raw.replace(secret, placeholder)
        if raw and not quiet:
            print(raw if raw.endswith("\n") else raw + "\n", end="")
        # the record keeps the line quoted as a shell would need it, so a runbook can run it again
        _shot_save(d, args.label or cmd[0], f"$ {line}\n{raw}", line,
                   st.get("phase", "enum"), cmd=line, by=by, quiet=quiet, why=why, marks=marks, techniques=techs)
    finally:
        _running_mark(d, None)
    rc = proc.returncode
    if quiet and rc:                     # a signal is 128+n, as in the shell; a tool's 3 is 1
        sys.exit(1 if rc == 3 else 128 - rc if rc < 0 else rc)

# ----------------------------------------------------------------------------- working docs
# Each phase folder has a Markdown doc you write in. Blocks between
#   <!-- pentrail:auto NAME -->  and  <!-- pentrail:end NAME -->
# are filled by pentrail from state.json whenever something changes; everything
# outside them is yours and never touched.
DOC_FILES = {"scope": "scope.md", "enum": "enum.md", "foothold": "foothold.md",
             "privesc": "privesc.md", "lateral": "lateral.md", "report": "report.md"}
AUTO_NOTE = ("<!-- pentrail fills the blocks between 'pentrail:auto' and 'pentrail:end' "
             "markers; edits inside them are overwritten. Write anywhere else. -->")

def _auto(name):
    return f"<!-- pentrail:auto {name} -->\n<!-- pentrail:end {name} -->"

SCOPE_TEMPLATE = """# Scope - {name}

<!-- One asset per line under the right heading; text after the asset is a comment.
     Forms: 10.10.10.5 | 10.10.10.0/24 | 10.10.10.1-50 | app.example.com | *.example.com
            | https://example.com/api
     *.example.com covers the subdomains, not example.com itself: list that too if it is in.
     pentrail reads this file. In a capture, commands aimed at hosts outside the scope are
     stopped before they run, and only in-scope results are logged. -->

## In scope
{in_lines}
## Out of scope

## Rules of engagement
- Client / program:
- Testing window:
- Rate limits:
- Test accounts:
- Not allowed:
- Contact:
{rules}{derived}"""

# The PeTe rules: what an AI assistant (PeTe, the AI layer in ai/claude/) may run in a
# project on its own. ai/claude/rules.md carries the same block; 'pentrail config
# pete_rules on' puts it into new projects without the AI layer.
RULES_BLOCK = """<!-- pentrail:rules -->
### PeTe rules (AI assistant)
<!-- What an AI assistant (PeTe) may run here on its own. allow = after one "go" from
     you per round, ask = its own yes every time, deny = never. Change the word after
     the colon to change a rule, or run 'pentrail gate <rule> <off|ask|allow>'. PeTe stops
     at the finding by default; opening exploitation or credentialed_enum lets it go further,
     always in scope, through 'pentrail shot', asking per command and recorded. brute_force,
     password_spraying, dos, mitm and cracking stay deny (gate refuses to raise them). -->
- passive_recon: allow - public sources only: DNS records, certificate logs, archives
- port_scan: allow - nmap, rustscan, masscan against in-scope hosts
- max_scan_rate: 1000 - packets per second at most (nmap --max-rate, masscan --rate)
- service_enum: allow - versions, banners, safe NSE scripts, anonymous and null-session checks
- web_content_discovery: allow - ffuf, feroxbuster, gobuster, vhost fuzzing, crawling
- vuln_scripts: ask - nmap --script vuln, nikto, nuclei: probes for known flaws
- credentialed_enum: ask - enumeration with credentials you hand to PeTe, or {{jwt}} tokens
- browser_login: ask - a browser window for you to log in; pentrail keeps its tokens
- root_commands: ask - anything that needs sudo (UDP and SYN scans)
- brute_force: deny - guessing passwords or default logins against a service
- password_spraying: deny - trying one password on many accounts
- exploitation: deny - PeTe stops at the finding; exploiting it is yours to decide
- mitm: deny - responder, ntlmrelayx, mitm6, bettercap: capturing or relaying traffic
- cracking: deny - hashcat, john, aircrack-ng: PeTe surfaces the hash and asks, it never cracks in place
- dos: deny - anything that may slow down or crash a service
- fast_mode: off - on: a one-line plan is enough when every step is allow
<!-- pentrail:end rules -->
"""
RULES_RE = re.compile(r"<!-- pentrail:rules -->.*?<!-- pentrail:end rules -->\n?", re.S)

SCOPE_DERIVED = """
## Resolved into the scope
<!-- Names that point into your in-scope IPs or ranges, found by captures and by
     'pentrail scope resolve'. Not wanted? List the name under Out of scope. -->
<!-- pentrail:auto resolved -->
<!-- pentrail:end resolved -->

## Scope conflicts
<!-- Where the scope contradicts itself, directly or through DNS. Out of scope wins
     until you settle it with the client or program. -->
<!-- pentrail:auto conflicts -->
<!-- pentrail:end conflicts -->
"""

ENUM_TEMPLATE = """# Enumeration - {name}

{note}

## Overview
{overview}

<!-- pentrail:hosts - a section per host is added above this line -->

## Hostnames & subdomains
{names}

## Commands run
{commands}

## Notes

"""

HOST_SECTION = """## {title}
<!-- pentrail:host {addr} -->

### Ports & services
{ports}

### Web
{web}

### Hostnames
{names}

### Leads
{leads}

### Logged notes
{notes}

### Notes

"""

PHASE_TITLES = {"foothold": "Foothold", "privesc": "Privilege escalation", "lateral": "Lateral movement"}

PHASE_TEMPLATE = """# {title} - {name}

{note}

## Summary
<!-- One or two sentences: what you achieved in this phase and on which host. -->

## Steps
<!-- Numbered steps someone else can follow. The commands pentrail recorded in this
     phase are listed under 'Commands run'; copy the ones that matter. -->

## Result
<!-- What you ended up with, and the proof (add screenshots with 'pentrail shot'). -->
{extra}
## Notes

## Commands run
{commands}

## Evidence
{evidence}
"""

REPORT_TEMPLATE = """# Penetration test report - {name}

{meta}

## Executive summary
<!-- For the reader who stops here: what was tested, the most serious issues, and what to
     fix first. Two or three short paragraphs. -->

## Scope
{scope}

## Methodology
<!-- Your approach. The default text below is yours to change. -->
Testing followed these phases: scoping, enumeration, foothold, privilege escalation, lateral
movement and reporting. Every command was recorded with its time, and the evidence referenced
in this report is kept with the project.

## Findings overview
{summary}

## Findings
{findings}

## Walkthrough
{path}

## Conclusion & recommendations
<!-- Overall security posture and the recommended next steps, most important first. -->

## Appendix
{appendix}
"""

FINDING_TEMPLATE = """# {fid} - {title}

| Field | Value |
|---|---|
| Severity | {sev} |
| CVSS | |
| Asset | {asset} |
| Weakness | {cwe} |
| Status | open |
| Found | {found} |

## Summary
<!-- What the issue is and where, in one or two sentences anyone understands. -->

## Steps to reproduce
{steps}

## Impact
<!-- What this means for the client or program. -->

## Remediation
<!-- How to fix it; link vendor advisories where they exist. -->

## Evidence
{evidence}
"""

BLOCK_RE = re.compile(r"(<!-- pentrail:auto (?P<name>[^>]*?) -->\n)(?P<body>.*?)(<!-- pentrail:end (?P=name) -->)", re.S)

def set_blocks(text, blocks):
    """Replace the bodies of the named auto blocks; leaves everything else alone."""
    def sub(m):
        name = m.group("name").strip()
        if name not in blocks:
            return m.group(0)
        body = blocks[name].rstrip("\n")
        return m.group(1) + (body + "\n" if body else "") + m.group(4)
    return BLOCK_RE.sub(sub, text)

def get_block(text, name):
    m = re.search(r"<!-- pentrail:auto %s -->\n(.*?)<!-- pentrail:end %s -->"
                  % (re.escape(name), re.escape(name)), text, re.S)
    return m.group(1) if m else None

def _cell(s):
    return str(s or "").replace("|", "\\|").replace("\n", " ")

def ensure_docs(d, scope_assets=()):
    """Write the doc templates that are missing (never overwrites)."""
    name = d.name
    make = {
        "scope": lambda: SCOPE_TEMPLATE.format(
            name=name, in_lines="".join(f"- {a}\n" for a in scope_assets), derived=SCOPE_DERIVED,
            rules="\n" + RULES_BLOCK if cfg_on("pete_rules") else ""),
        "enum": lambda: ENUM_TEMPLATE.format(
            name=name, note=AUTO_NOTE, overview=_auto("overview"), names=_auto("names"),
            commands=_auto("commands enum")),
        "report": lambda: REPORT_TEMPLATE.format(
            name=name, meta=_auto("meta"), scope=_auto("scope"), summary=_auto("findings-summary"),
            findings=_auto("findings"), path=_auto("walkthrough"), appendix=_auto("appendix")),
    }
    for p in PHASE_TITLES:
        make[p] = (lambda p=p: PHASE_TEMPLATE.format(
            title=PHASE_TITLES[p], name=name, note=AUTO_NOTE,
            extra=("\n## Host chain\n" + _auto("chain") + "\n") if p == "lateral" else "",
            commands=_auto(f"commands {p}"), evidence=_auto(f"evidence {p}")))
    for p, fn in make.items():
        f = phase_dir(d, p) / DOC_FILES[p]
        if not f.exists():
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(fn())
    (d / "5-report" / "findings").mkdir(parents=True, exist_ok=True)
    if not (d / NOTES_DOC).exists():
        (d / NOTES_DOC).write_text(NOTES_TEMPLATE.format(name=name))

def _add_notes_block(text, addr):
    """Give a host section made before notes existed its 'Logged notes' block, just
    above its own Notes heading (nothing of yours moves)."""
    start = text.find(f"<!-- pentrail:host {addr} -->")
    nxt = text.find("\n## ", start)
    end = nxt if nxt >= 0 else len(text)
    at = text.find("\n### Notes", start, end)
    at = at + 1 if at >= 0 else end
    return text[:at] + "### Logged notes\n" + _auto(f"notes {addr}") + "\n\n" + text[at:]

def _write_if_changed(f, old, new):
    if new != old:
        tmp = f.with_name(f.name + f".tmp.{os.getpid()}")
        tmp.write_text(new)
        os.replace(tmp, f)

def _src_md(st, cid):
    c = cmd_by_id(st, cid) if cid else None
    if not c:
        return ""
    cmd = c["cmd"] if len(c["cmd"]) <= 90 else c["cmd"][:89] + "…"
    return f"`{cmd}` ({c['ts'][:16]}" + (f", by {c['via']}" if c.get("via") else "") + ")"

def render_ports(st, h):
    if not h["ports"]:
        return "_none yet_"
    rows = ["| Port | Service | Version | Found by |", "|---|---|---|---|"]
    for p in sorted(h["ports"], key=lambda p: (p["proto"], p["port"])):
        rows.append(f"| {p['port']}/{p['proto']} | {_cell(p['service'])} | {_cell(p.get('version'))} | "
                    f"{_cell(_src_md(st, p.get('by')))} |")
    return "\n".join(rows)

def render_web(st, host):
    h = _find_host(st, host)
    keys = _keys(h) if h else {host}
    ws = sorted((w for w in st["web"] if w["host"] in keys), key=lambda w: w["url"])
    if not ws:
        return "_none yet_"
    return "\n".join(f"- `{w.get('status') or '-'}` {w['url']}" + (f" - {w['note']}" if w.get("note") else "")
                     + (f" <sub>{_src_md(st, w.get('by'))}</sub>" if w.get("by") else "") for w in ws)

def render_host_names(st, h):
    names = sorted(set(h.get("aliases", [])) | {n["name"] for n in st["names"] if n.get("ip") == h["ip"]})
    return "\n".join(f"- {n}" for n in names) if names else "_none yet_"

def render_leads(st, host):
    h = _find_host(st, host)
    keys = _keys(h) if h else {host}
    vs = sorted((v for v in st["vectors"] if v.get("host") in keys),
                key=lambda v: (STATUS_ORDER.get(v["status"], 1), v["id"]))
    if not vs:
        return "_none yet_"
    return "\n".join(f"- **#{v['id']}** `{v['status']}` [{v.get('type', 'misc')}] {v['desc']}"
                     + (f" -> **{v['finding']}**" if v.get("finding") else "")
                     + (f" <sub>{_src_md(st, v.get('by'))}</sub>" if v.get("by") else "") for v in vs)

# enum.md held a per-host checklist of commands to run until 1.10.0. The doc is now
# what was found; the plan is 'pentrail next'. A section exactly as pentrail wrote it
# (heading + its auto block) is removed on the next sync.
_OLD_CHECKLIST = re.compile(r"^### Checklist\n<!-- pentrail:auto checklist ([^>]*?) -->\n"
                            r".*?<!-- pentrail:end checklist \1 -->\n+", re.M | re.S)

def render_overview(st):
    if not st["hosts"]:
        return "_no hosts yet: run a scan inside 'pentrail capture'_"
    rows = ["| Host | Name | OS | Open ports | Web | Leads | Owned |", "|---|---|---|---|---|---|---|"]
    for h in st["hosts"]:
        keys = _keys(h)
        web = sum(1 for w in st["web"] if w["host"] in keys)
        leads = sum(1 for v in st["vectors"] if v.get("host") in keys and v["status"] in ("open", "working"))
        rows.append(f"| {h['ip']} | {_cell(h.get('name'))} | {_cell(h.get('os'))} | {_cell(_ports_short(h, 8))} "
                    f"| {web} | {leads} | {'yes' if h['owned'] else ''} |")
    return "\n".join(rows)

def render_names(st):
    if not st["names"]:
        return "_none yet_"
    rows = ["| Name | IP | Found by |", "|---|---|---|"]
    for n in sorted(st["names"], key=lambda n: n["name"]):
        rows.append(f"| {n['name']} | {n.get('ip') or ''} | {_cell(_src_md(st, n.get('by')))} |")
    return "\n".join(rows)

def render_commands(st, phase=None):
    cs = [c for c in st["commands"] if phase is None or c.get("phase") == phase]
    if not cs:
        return "_none yet_"
    who = any(c.get("via") for c in cs)       # a By column once someone else ran something
    rows = ["| Time | Host | Command |" + (" By |" if who else "") + " Exit | Recording |",
            "|---|---|---|" + ("---|" if who else "") + "---|---|"]
    for c in cs:
        rows.append(f"| {c['ts'][:16]} | {_cell(', '.join(c.get('hosts', [])[:2]))} | `{_cell(c['cmd'])}` | "
                    + (f"{_cell(c.get('via'))} | " if who else "")
                    + f"{'' if c.get('rc') is None else c['rc']} | {_cell(c.get('file'))} |")
    return "\n".join(rows)

def render_evidence(d, phase):
    ev = phase_dir(d, phase) / "evidence"
    files = sorted(f for f in ev.rglob("*") if f.is_file()) if ev.is_dir() else []
    if not files:
        return "_none yet_"
    out = []
    for f in files:
        r = rel(phase_dir(d, phase) / DOC_FILES[phase], f).replace(os.sep, "/")
        r = os.path.relpath(str(f), str(phase_dir(d, phase)))
        out.append(f"- ![{f.name}]({r})" if f.suffix == ".png" else f"- [{f.name}]({r})")
    return "\n".join(out)

def render_resolved(scope, st):
    rows = resolved_into_scope(scope)
    if not rows:
        return "_none yet_"
    by = {n["name"]: n.get("by") for n in st["names"]}
    return "\n".join(f"- {name} -> {', '.join(ips)} (in {entry})"
                     + (f" <sub>{_src_md(st, by[name])}</sub>" if by.get(name) else "")
                     for name, ips, entry in rows)

def render_conflicts(scope):
    conflicts, notes = scope_conflicts(scope)
    if not conflicts and not notes:
        return "_none_"
    out = [f"- **{c}**" for c in conflicts] + [f"- {x}" for x in notes[:30]]
    return "\n".join(out + ([f"- ... {len(notes) - 30} more"] if len(notes) > 30 else []))

def render_chain(d):
    lines = [l for l in _read(d / "logbook.md").splitlines() if "`pivot" in l]
    out = []
    for l in lines:
        m = re.search(r"`pivot\s*`\s*(.*)$", l)
        out.append(f"- {l[2:18]}  {m.group(1) if m else ''}")
    return "\n".join(out) if out else "_none yet: 'pentrail pivot <from> <to> --via <how>'_"

# ----------------------------------------------------------------------------- notes
# Quick notes from the terminal, tied to a host (the active box unless you say
# otherwise). They show in notes.md, grouped by host, and in the host's section of
# enum.md. Hosts, leads (#3), findings (F01) and other notes (N2) that a note
# mentions become links, and every host lists the notes that mention it.
NOTES_DOC = "notes.md"
NOTES_TEMPLATE = """# Notes - {name}

<!-- Quick notes from the terminal: pentrail note "<text>" goes on the active box,
     pentrail note -t <host> "<text>" on another one. Hosts, leads (#3), findings (F01)
     and other notes (N2) you mention become links. Your own notes go at the bottom. -->

## By host
<!-- pentrail:auto notes-by-host -->
<!-- pentrail:end notes-by-host -->

## Not tied to a host
<!-- pentrail:auto notes-general -->
<!-- pentrail:end notes-general -->

## Your notes

"""

def gh_slug(text):
    """The anchor GitHub, VS Code and pentrail's HTML export give a heading."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)       # a link counts as its text
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")

def _linkable_name(name):
    # host names like 'box1' or 'dc01.corp.local' are safe to link; 'web' is not
    return bool(name) and len(name) >= 3 and bool(re.search(r"[\d.]", name))

def _host_title(h):
    return h["ip"] + (f" ({h['name']})" if h.get("name") else "")

def _note_links(d, st, enum_text=None):
    """Everything a note can point at, for link_note()."""
    text = enum_text if enum_text is not None else _read(phase_dir(d, "enum") / DOC_FILES["enum"])
    anchors, last = {}, ""
    for line in text.splitlines():
        if line.startswith("## "):
            last = line[3:]
        m = re.match(r"<!-- pentrail:host (\S+) -->", line)
        if m:
            anchors[m.group(1)] = gh_slug(last)
    keys = {}
    for h in st["hosts"]:
        for k in [h["ip"], *h.get("aliases", []), *([h["name"]] if _linkable_name(h.get("name")) else [])]:
            keys.setdefault(k.lower(), h["ip"])
    return {"keys": keys, "anchors": anchors, "hosts": {h["ip"]: h for h in st["hosts"]},
            "cmds": {c["id"]: c for c in st["commands"]},
            "findings": {x["id"].upper(): rel(d, x["path"]) for x in list_findings(d)},
            "vectors": {v["id"]: v.get("host", "") for v in st["vectors"]},
            "notes": {n["id"]: n.get("host", "") for n in st["notes"]}}

def _notes_anchor(L, host):
    h = L["hosts"].get(host)
    return gh_slug(_host_title(h)) if h else "not-tied-to-a-host"

def _mention_re(L):
    """One pattern for everything a note can mention; built once per _note_links()."""
    if "_re" not in L:
        keys = sorted(L["keys"], key=len, reverse=True)
        hosts = "|".join(re.escape(k) for k in keys) or r"(?!x)x"
        L["_re"] = re.compile(r"(?P<f>\bF\d{2,}\b)|(?<![\w#&])#(?P<v>\d+)\b|\bN(?P<n>\d+)\b"
                              r"|(?<![\w.\-/])(?i:(?P<h>" + hosts + r"))(?![\w\-]|\.\w)")
    return L["_re"]

def _mentions(n, L):
    """The hosts a note's text names (read once per note)."""
    seen = L.setdefault("_mentions", {})
    if n["id"] not in seen:
        seen[n["id"]] = {L["keys"][m.group("h").lower()] for m in _mention_re(L).finditer(n["text"]) if m.group("h")}
    return seen[n["id"]]

def link_note(text, L, base=""):
    """Note text with hosts, leads, findings and notes as Markdown links, relative
    to a doc in folder 'base' ('' = the project folder, '1-enum' = enum.md)."""
    up = "../" if base else ""
    enum = "" if base == "1-enum" else f"{up}1-enum/enum.md"
    notes = f"{up}{NOTES_DOC}" if base else ""
    def host(addr, label):
        anc = L["anchors"].get(L["keys"].get((addr or "").lower(), addr))   # a name -> its host
        return f"[{label}]({enum}#{anc})" if anc else label
    def sub(m):
        if m.group("f"):
            p = L["findings"].get(m.group("f").upper())
            return f"[{m.group('f')}]({up}{p})" if p else m.group(0)
        if m.group("v"):
            vid = int(m.group("v"))
            return host(L["vectors"][vid], f"#{vid}") if vid in L["vectors"] else m.group(0)
        if m.group("n"):
            nid = int(m.group("n"))
            return f"[N{nid}]({notes}#{_notes_anchor(L, L['notes'][nid])})" if nid in L["notes"] else m.group(0)
        return host(L["keys"][m.group("h").lower()], m.group("h"))
    parts = text.split("`")
    for i in range(0, len(parts), 2):            # leave `code` alone
        parts[i] = _mention_re(L).sub(sub, parts[i])
    return "`".join(parts)

def note_line(st, n, L, base=""):
    c = L["cmds"].get(n.get("by")) if n.get("by") else None
    after = f" <sub>after `{c['cmd'][:80].replace('`', chr(39))}`</sub>" if c else ""
    return f"- **N{n['id']}** {n['ts'][:16]} · {n.get('phase', '')} · {link_note(n['text'], L, base)}{after}"

def render_notes_by_host(st, L):
    out = []
    for h in st["hosts"]:
        own = [n for n in st["notes"] if n.get("host") == h["ip"]]
        men = [n for n in st["notes"] if n.get("host") != h["ip"] and h["ip"] in _mentions(n, L)]
        if not own and not men:
            continue
        anc = L["anchors"].get(h["ip"])
        out.append(f"### [{_host_title(h)}](1-enum/enum.md#{anc})" if anc else f"### {_host_title(h)}")
        out += [note_line(st, n, L) for n in own]
        if men:
            out.append("- _mentioned in_ " + ", ".join(
                f"[N{n['id']}](#{_notes_anchor(L, n.get('host'))})" for n in men))
        out.append("")
    return "\n".join(out).strip() or '_no notes yet: pentrail note "<text>"_'

def render_notes_general(st, L):
    ns = [n for n in st["notes"] if n.get("host") not in L["hosts"]]
    return "\n".join(note_line(st, n, L) + (f" _(was on {n['host']})_" if n.get("host") else "")
                     for n in ns) or "_none_"

def render_host_notes(st, h, L):
    own = [n for n in st["notes"] if n.get("host") == h["ip"]]
    men = [n for n in st["notes"] if n.get("host") != h["ip"] and h["ip"] in _mentions(n, L)]
    lines = [note_line(st, n, L, "1-enum") for n in own]
    if men:
        lines.append("- _mentioned in_ " + ", ".join(
            f"[N{n['id']}](../{NOTES_DOC}#{_notes_anchor(L, n.get('host'))})" for n in men))
    return "\n".join(lines) or '_none yet: pentrail note "<text>"_'

@with_lock
def cmd_note(args):
    """A quick note on the active box (or -t <host>, or -t none for the project)."""
    d = require_engagement()
    st = load_state(d)
    text = " ".join(args.text).strip()
    host = st.get("target", "")
    if args.target:
        if args.target.lower() in ("-", "none", "general", "project"):
            host = ""
        else:
            h = _find_host(st, args.target)
            if not h:
                die(f"Unknown host {args.target} (see 'pentrail hosts'); -t none for a project note")
            host = h["ip"]
    m = _live_capture()
    cap = [c for c in st["commands"] if m and c.get("file") == rel(d, Path(m["file"]))]
    nid = max([n["id"] for n in st["notes"]] + [st.get("note_seq", 0)]) + 1   # never reuse a number
    st["note_seq"] = nid
    st["notes"].append({"id": nid, "text": text, "host": host, "phase": st.get("phase", "enum"),
                        "ts": _now(), "by": cap[-1]["id"] if cap else None})
    save_state(d, st)
    log_event("note", f"N{nid}" + (f" [{host}]" if host else "") + f" {text}")
    ok(f"Note N{nid}" + (f" on {host}" if host else " (project)") + f" -> {NOTES_DOC}"
       + (", 1-enum/enum.md" if host else ""))

@with_lock
def cmd_notes(args):
    """List notes (all, or for one host), remove one, or change its text."""
    d = require_engagement()
    st = load_state(d)
    words = list(args.rest or [])
    if words and words[0].lower() in ("rm", "del", "remove", "edit"):
        act = words[0].lower()
        nid = int(re.sub(r"^[Nn]", "", words[1])) if len(words) > 1 and re.fullmatch(r"[Nn]?\d+", words[1]) else None
        n = next((x for x in st["notes"] if x["id"] == nid), None)
        if not n:
            die("Usage: pentrail notes rm <N>   |   pentrail notes edit <N> \"<new text>\"")
        if act == "edit":
            if len(words) < 3:
                die("Usage: pentrail notes edit <N> \"<new text>\"")
            n["text"] = " ".join(words[2:])
            log_event("note", f"N{nid} edited: {n['text']}")
            ok(f"N{nid} changed")
        else:
            st["notes"] = [x for x in st["notes"] if x is not n]
            log_event("note", f"N{nid} removed ({n['text']})")
            ok(f"N{nid} removed")
        save_state(d, st)
        return
    L = _note_links(d, st)
    want = None
    if words:
        h = _find_host(st, words[0])
        if not h:
            die(f"Unknown host {words[0]} (see 'pentrail hosts')")
        want = h["ip"]
    ns = [n for n in st["notes"] if want is None or n.get("host") == want or want in _mentions(n, L)]
    if not ns:
        info('No notes yet. Add one with: pentrail note "<text>"  (on the active box, or -t <host>)')
        return
    for n in ns:
        on = n.get("host") or "project"
        tag = "" if want is None or n.get("host") == want else f" {DIM}(mentions it){N}"
        print(f"  {B}N{n['id']:<3}{N} {DIM}{n['ts'][5:16]} {n.get('phase', ''):<8}{N} {C}{on:<15}{N} {n['text']}{tag}")
    print(f"\n{B}{len(ns)} note(s){N}, also in {NOTES_DOC}. Change one: pentrail notes edit <N> \"<text>\"")


_DOC_WARNED = []

def sync_docs(d, st):
    """Refresh every auto block in the phase docs (the report is refreshed by
    'pentrail report'). Docs never break a command: problems are a warning."""
    try:
        ensure_docs(d)
        f = d / SCOPE_DOC
        old = f.read_text()
        text = old if "<!-- pentrail:auto resolved -->" in old else old.rstrip("\n") + "\n" + SCOPE_DERIVED
        scope = Scope(d, st)
        _write_if_changed(f, old, set_blocks(text, {"resolved": render_resolved(scope, st),
                                                    "conflicts": render_conflicts(scope)}))
        f = phase_dir(d, "enum") / DOC_FILES["enum"]
        old = f.read_text()
        text = _OLD_CHECKLIST.sub("", old)
        for h in st["hosts"]:
            if f"<!-- pentrail:host {h['ip']} -->" not in text:
                title = h["ip"] + (f" ({h['name']})" if h.get("name") else "")
                sec = HOST_SECTION.format(title=title, addr=h["ip"], ports=_auto(f"ports {h['ip']}"),
                                          web=_auto(f"web {h['ip']}"), names=_auto(f"names {h['ip']}"),
                                          leads=_auto(f"leads {h['ip']}"), notes=_auto(f"notes {h['ip']}"))
                mark = "<!-- pentrail:hosts"
                text = text.replace(mark, sec + mark, 1) if mark in text else text.rstrip("\n") + "\n\n" + sec
            elif f"<!-- pentrail:auto notes {h['ip']} -->" not in text:
                text = _add_notes_block(text, h["ip"])        # host sections from before notes
        L = _note_links(d, st, text)
        blocks = {"overview": render_overview(st), "names": render_names(st),
                  "commands enum": render_commands(st, "enum")}
        for h in st["hosts"]:
            a = h["ip"]
            blocks.update({f"ports {a}": render_ports(st, h), f"web {a}": render_web(st, a),
                           f"names {a}": render_host_names(st, h), f"leads {a}": render_leads(st, a),
                           f"notes {a}": render_host_notes(st, h, L)})
        _write_if_changed(f, old, set_blocks(text, blocks))
        f = d / NOTES_DOC
        old = f.read_text()
        _write_if_changed(f, old, set_blocks(old, {"notes-by-host": render_notes_by_host(st, L),
                                                   "notes-general": render_notes_general(st, L)}))
        for p in PHASE_TITLES:
            f = phase_dir(d, p) / DOC_FILES[p]
            old = f.read_text()
            blocks = {f"commands {p}": render_commands(st, p), f"evidence {p}": render_evidence(d, p)}
            if p == "lateral":
                blocks["chain"] = render_chain(d)
            _write_if_changed(f, old, set_blocks(old, blocks))
    except (OSError, ValueError, KeyError) as e:
        if not _DOC_WARNED:
            _DOC_WARNED.append(1)
            warn(f"Could not update the working docs: {e}")

# ----------------------------------------------------------------------------- findings
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
# A starting severity and weakness per vector type; you set the real ones.
TYPE_DEFAULTS = {
    "sqli": ("High", "CWE-89"), "lfi": ("High", "CWE-22"), "rfi": ("High", "CWE-98"),
    "rce": ("Critical", "CWE-78"), "upload": ("High", "CWE-434"), "xxe": ("High", "CWE-611"),
    "ssrf": ("High", "CWE-918"), "deserial": ("Critical", "CWE-502"), "xss": ("Medium", "CWE-79"),
    "default-cred": ("High", "CWE-1392"), "cred": ("High", "CWE-522"), "web": ("Medium", ""),
    "smb": ("Medium", "CWE-284"), "ftp": ("Medium", "CWE-284"), "nfs": ("Medium", "CWE-284"),
    "snmp": ("Medium", "CWE-1188"), "sudo": ("High", "CWE-269"), "suid": ("High", "CWE-269"),
    "cron": ("High", "CWE-732"), "kernel": ("High", "CWE-1104"), "privesc": ("High", "CWE-269"),
}

def findings_dir(d):
    p = d / "5-report" / "findings"
    p.mkdir(parents=True, exist_ok=True)
    return p

def _field(text, name):
    m = re.search(r"^\|\s*%s\s*\|\s*(.*?)\s*\|\s*$" % re.escape(name), text, re.M | re.I)
    return m.group(1).strip() if m else ""

def list_findings(d):
    out = []
    p = d / "5-report" / "findings"
    for f in sorted(p.glob("F*.md")) if p.is_dir() else []:
        text = _read(f)
        m = re.search(r"^#\s+(F\d+)\s+-\s+(.+)$", text, re.M)
        sev = _field(text, "Severity").capitalize() or "Info"
        out.append({"id": m.group(1) if m else f.stem.split("-")[0], "title": m.group(2).strip() if m else f.stem,
                    "sev": sev if sev in SEVERITIES else "Info", "asset": _field(text, "Asset"),
                    "status": _field(text, "Status") or "open", "path": f, "text": text})
    return sorted(out, key=lambda x: (SEVERITIES.index(x["sev"]), x["id"]))

def _slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:40] or "finding"

def create_finding(d, st, title, vec=None, sev=None):
    nums = [int(re.match(r"F(\d+)", f.name).group(1)) for f in findings_dir(d).glob("F*.md")
            if re.match(r"F(\d+)", f.name)]
    fid = f"F{max(nums, default=0) + 1:02d}"
    dsev, cwe = TYPE_DEFAULTS.get((vec or {}).get("type", ""), ("Medium", ""))
    if vec and vec.get("sev"):
        dsev = vec["sev"].capitalize() if vec["sev"].capitalize() in SEVERITIES else dsev
    sev = (sev or dsev).capitalize()
    c = cmd_by_id(st, (vec or {}).get("by")) if vec else None
    steps, evidence = [], []
    if c:
        steps.append(f"1. Run:\n\n   ```\n   {c['cmd']}\n   ```\n\n   <!-- recorded {c['ts']} in {c.get('file')} -->")
        if c.get("file"):
            kind = "screenshot" if c["file"].endswith((".png", ".svg")) else "recording"
            evidence.append(f"- `{c['file']}` ({kind}, {c['ts'][:16]})")
        if c.get("shot"):
            evidence.append(f"- `{c['shot']}` (screenshot of the command and its output)")
        pic = next((x for x in (c.get("shot"), c.get("file")) if x and x.endswith((".png", ".svg"))), None)
        if pic:                                         # the finding file is two folders down
            evidence.append(f"\n![Screenshot: {re.sub(r'[][|`]', '', c['cmd'][:80])}](../../{pic})")
    if vec and vec.get("excerpt"):
        steps.append("2. Output:\n\n```text\n" + vec["excerpt"].strip("\n") + "\n```")
    if not steps:
        steps.append("1. ")
    asset = (vec or {}).get("url") or (vec or {}).get("host") or st.get("target", "")
    text = FINDING_TEMPLATE.format(fid=fid, title=title, sev=sev, asset=asset, cwe=cwe,
                                   found=(c["ts"][:16] if c else _now()[:16]),
                                   steps="\n\n".join(steps), evidence="\n".join(evidence) or "- ")
    f = findings_dir(d) / f"{fid}-{_slug(title)}.md"
    f.write_text(text)
    return fid, f

def clean_md(text):
    """Markdown without pentrail's markers and template hints (for reports/pasting)."""
    text = re.sub(r"<!--.*?-->\n?", "", text, flags=re.S)
    return re.sub(r"\n{3,}", "\n\n", text).strip() + "\n"

@with_lock
def cmd_finding(args):
    """List findings, create one from a vector or a title, or print one clean."""
    d = require_engagement()
    st = load_state(d)
    words = list(args.rest or [])
    if not words:
        fs = list_findings(d)
        if not fs:
            info("No findings yet. Turn a confirmed lead into one: pentrail finding <vector-id>, "
                 "or pentrail finding \"<title>\".")
            return
        want = (getattr(args, "status", None) or "").lower()
        if want:
            fs = [x for x in fs if (x["status"] or "open").lower() == want]
        sort = getattr(args, "sort", None) or "severity"
        if sort == "asset":
            fs.sort(key=lambda x: (x["asset"].lower(), SEVERITIES.index(x["sev"]), x["id"]))
        elif sort == "id":
            fs.sort(key=lambda x: x["id"])
        elif sort == "status":
            fs.sort(key=lambda x: ((x["status"] or "open").lower(), SEVERITIES.index(x["sev"]), x["id"]))
        # "severity" (default): list_findings already returns severity-then-id order
        if not fs:
            info(f"No findings with status '{want}'. "
                 "Statuses in use: " + ", ".join(sorted({(x['status'] or 'open').lower() for x in list_findings(d)})))
            return
        for x in fs:
            col = {"Critical": R, "High": R, "Medium": Y, "Low": C}.get(x["sev"], DIM)
            print(f"  {x['id']:<4} {col}{x['sev']:<9}{N} {x['title']}  {DIM}{x['asset']}  {rel(d, x['path'])}{N}")
        label = f" ({want})" if want else ""
        print(f"\n{B}{len(fs)} finding(s){N}{label}, by {sort}. Print one ready to paste: pentrail finding F01")
        return
    key = words[0]
    if re.fullmatch(r"[Ff]\d+", key) and len(words) == 1:
        x = next((x for x in list_findings(d) if x["id"].lower() == key.lower()), None)
        if not x:
            die(f"No finding {key.upper()} (see 'pentrail finding')")
        print(clean_md(x["text"]), end="")
        return
    vec = None
    if key.isdigit() and len(words) == 1:
        vec = next((v for v in st["vectors"] if v["id"] == int(key)), None)
        if not vec:
            die(f"No attack vector #{key} (see 'pentrail vectors')")
        if vec.get("finding"):
            die(f"Vector #{key} is already finding {vec['finding']}")
        title = re.sub(r"^(web|nuclei):\s*", "", vec["desc"])
    else:
        title = " ".join(words)
    sev = args.severity
    if sev and sev.capitalize() not in SEVERITIES:
        die(f"Severity is one of: {', '.join(SEVERITIES)}")
    fid, f = create_finding(d, st, title, vec, sev)
    if vec:
        vec["finding"], vec["status"] = fid, "done"
    save_state(d, st)
    log_event("finding", f"{fid} {title}" + (f" (from vector #{vec['id']})" if vec else ""))
    ok(f"Finding {fid}: {rel(d, f)}")
    print(f"    {DIM}fill in Summary, Impact and Remediation; 'pentrail report' puts it in the report{N}")

# ----------------------------------------------------------------------------- report
def _demote(text, by=1):
    return re.sub(r"^(#{1,5}) ", lambda m: "#" * min(6, len(m.group(1)) + by) + " ", text, flags=re.M)

def _drop_empty_headings(text):
    """Remove headings that have nothing under them (template sections not filled in)."""
    lines, out = text.split("\n"), []
    for i, l in enumerate(lines):
        m = re.match(r"^(#{1,6}) ", l)
        if m:
            lvl, has = len(m.group(1)), False
            for nxt in lines[i + 1:]:
                h = re.match(r"^(#{1,6}) ", nxt)
                if h and len(h.group(1)) <= lvl:
                    break
                if nxt.strip() and not h:
                    has = True
                    break
            if not has:
                continue
        out.append(l)
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip()

def _phase_story(d, p):
    """The text you wrote in a phase doc; pentrail's own lists and empty sections left out."""
    text = _read(phase_dir(d, p) / DOC_FILES[p])
    text = re.sub(r"<!-- pentrail:auto .*?<!-- pentrail:end [^>]*-->", "", text, flags=re.S)
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    text = re.sub(r"^# .*\n", "", text)
    text = re.sub(r"(?ms)^## (?:Commands run|Evidence|Host chain|Overview|Hostnames & subdomains)\n.*?(?=^## |\Z)", "", text)
    return _demote(_drop_empty_headings(text), 2)

def _secrets(st):
    return sorted({c.get("secret") for c in _norm_creds(st) if c.get("secret")}, key=len, reverse=True)

# MITRE ATT&CK: tag a shot with a technique id (T1046, T1021.002) so the report and the
# graph show which techniques the engagement exercised. A small map gives common ids a
# tactic and a name; an unknown id is still recorded and shown by its id alone (no network,
# no bundled database to go stale).
ATTACK = {
    "T1595": ("Reconnaissance", "Active Scanning"),
    "T1590": ("Reconnaissance", "Gather Victim Network Information"),
    "T1592": ("Reconnaissance", "Gather Victim Host Information"),
    "T1589": ("Reconnaissance", "Gather Victim Identity Information"),
    "T1046": ("Discovery", "Network Service Discovery"),
    "T1135": ("Discovery", "Network Share Discovery"),
    "T1083": ("Discovery", "File and Directory Discovery"),
    "T1087": ("Discovery", "Account Discovery"),
    "T1018": ("Discovery", "Remote System Discovery"),
    "T1016": ("Discovery", "System Network Configuration Discovery"),
    "T1049": ("Discovery", "System Network Connections Discovery"),
    "T1057": ("Discovery", "Process Discovery"),
    "T1518": ("Discovery", "Software Discovery"),
    "T1082": ("Discovery", "System Information Discovery"),
    "T1069": ("Discovery", "Permission Groups Discovery"),
    "T1201": ("Discovery", "Password Policy Discovery"),
    "T1613": ("Discovery", "Container and Resource Discovery"),
    "T1526": ("Discovery", "Cloud Service Discovery"),
    "T1210": ("Discovery", "Exploitation of Remote Services"),
    "T1190": ("Initial Access", "Exploit Public-Facing Application"),
    "T1133": ("Initial Access", "External Remote Services"),
    "T1078": ("Initial Access", "Valid Accounts"),
    "T1021": ("Lateral Movement", "Remote Services"),
    "T1110": ("Credential Access", "Brute Force"),
    "T1557": ("Credential Access", "Adversary-in-the-Middle"),
    "T1040": ("Credential Access", "Network Sniffing"),
    "T1003": ("Credential Access", "OS Credential Dumping"),
    "T1552": ("Credential Access", "Unsecured Credentials"),
    "T1555": ("Credential Access", "Credentials from Password Stores"),
    "T1212": ("Credential Access", "Exploitation for Credential Access"),
    "T1068": ("Privilege Escalation", "Exploitation for Privilege Escalation"),
    "T1548": ("Privilege Escalation", "Abuse Elevation Control Mechanism"),
    "T1071": ("Command and Control", "Application Layer Protocol"),
    "T1213": ("Collection", "Data from Information Repositories"),
    "T1530": ("Collection", "Data from Cloud Storage"),
    "T1119": ("Collection", "Automated Collection"),
}
_ATTACK_TACTICS = ("Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration",
    "Impact", "Other")
_TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

def norm_techniques(vals):
    """Validate and normalise ATT&CK ids. Returns (kept, bad): 'T1046', '1046' and
    't1021.002' all become the T#### / T####.### form, and comma- or space-separated
    lists are split."""
    kept, bad = [], []
    for v in vals or []:
        for part in re.split(r"[,\s]+", str(v).strip()):
            if not part:
                continue
            t = part.upper()
            if not t.startswith("T"):
                t = "T" + t
            if _TECH_RE.match(t):
                if t not in kept:
                    kept.append(t)
            elif part not in bad:
                bad.append(part)
    return kept, bad

def _attack_info(tid):
    return ATTACK.get(tid) or ATTACK.get(tid.split(".")[0])

def attack_label(tid):
    """'T1046 Network Service Discovery' when the id is known, else the id alone."""
    info = _attack_info(tid)
    return f"{tid} {info[1]}" if info else tid

def attack_tactic(tid):
    info = _attack_info(tid)
    return info[0] if info else "Other"

def technique_coverage(st):
    """Techniques exercised, grouped by ATT&CK tactic and sorted by the tactic order:
    [(tactic, [(tid, [command id, ...]), ...]), ...]."""
    by_tech = {}
    for c in st.get("commands", []):
        for t in c.get("techniques") or []:
            by_tech.setdefault(t, []).append(c["id"])
    if not by_tech:
        return []
    order = {ta: i for i, ta in enumerate(_ATTACK_TACTICS)}
    groups = []
    for t in sorted(by_tech, key=lambda x: (order.get(attack_tactic(x), 99), x)):
        ta = attack_tactic(t)
        if not groups or groups[-1][0] != ta:
            groups.append((ta, []))
        groups[-1][1].append((t, by_tech[t]))
    return groups

def render_techniques(groups):
    """The ATT&CK coverage as a Markdown table for the report."""
    out = ["| Tactic | Technique | Commands |", "|---|---|---|"]
    for ta, techs in groups:
        for tid, ids in techs:
            info = _attack_info(tid)
            name = info[1] if info else "_(id only)_"
            out.append(f"| {ta} | `{tid}` {name} | {', '.join('#' + str(i) for i in ids)} |")
    return "\n".join(out)

def build_report(d, st, mask=False):
    """Fill the report's auto blocks from everything pentrail and you recorded."""
    ensure_docs(d)
    f = phase_dir(d, "report") / DOC_FILES["report"]
    fs = list_findings(d)
    figs = write_figures(d, st, fs, _secrets(st) if mask else ())
    scope = Scope(d, st)
    meta = ["| | |", "|---|---|",
            f"| Project | {_cell(d.name)} |",
            f"| Date | {datetime.now():%Y-%m-%d} |"]
    if CFG.get("author"):
        meta.append(f"| Tester | {_cell(CFG['author'])} |")
    first = min((c["ts"] for c in st["commands"]), default="")
    if first:
        meta.append(f"| Testing period | {first[:10]} - {max(c['ts'] for c in st['commands'])[:10]} |")
    meta += [f"| Hosts | {len(st['hosts'])} ({sum(1 for h in st['hosts'] if h['owned'])} owned) |",
             f"| Findings | {len(fs)} |"]
    sc = []
    if scope.defined:
        sc += ["**In scope**", ""] + [f"- {e['raw']}" for e in scope.inc]
        if scope.exc:
            sc += ["", "**Out of scope**", ""] + [f"- {e['raw']}" for e in scope.exc]
        rules = re.search(r"^## Rules of engagement\n(.*?)(?=^## |\Z)",      # not the PeTe rules
                          RULES_RE.sub("", _read(d / SCOPE_DOC)) + "\n", re.S | re.M)
        filled = [l for l in (rules.group(1).splitlines() if rules else []) if re.search(r":[ \t]*\S", l)]
        if filled:
            sc += ["", "**Rules of engagement**", ""] + filled
        res = resolved_into_scope(scope)
        if res:
            sc += ["", "**Hostnames resolving into the scope**", ""] + \
                  [f"- {n} -> {', '.join(ips)}" for n, ips, _ in res]
        conflicts, _ = scope_conflicts(scope)
        if conflicts:
            sc += ["", "**Scope conflicts** (settle these before you deliver)", ""] + [f"- {c}" for c in conflicts]
    else:
        sc.append("_No scope recorded (0-scope/scope.md)._")
    counts = {s: sum(1 for x in fs if x["sev"] == s) for s in SEVERITIES}
    summ = (["**Objectives**", "", render_objectives(st), ""] if st.get("objectives") else []) \
        + ([f"![Findings by severity]({figs['severity']})", ""] if figs.get("severity") else []) \
        + ["| Severity | Count |", "|---|---|"] + [f"| {s} | {counts[s]} |" for s in SEVERITIES]
    if fs:
        summ += ["", "| ID | Title | Severity | Asset | Status |", "|---|---|---|---|---|"]
        summ += [f"| {x['id']} | {_cell(x['title'])} | {x['sev']} | {_cell(x['asset'])} | {_cell(x['status'])} |"
                 for x in fs]
    else:
        summ += ["", "_No findings yet: 'pentrail finding <vector-id>' turns a confirmed lead into one._"]
    # a finding's pictures point two folders up (5-report/findings/); the report is one down
    findings = "\n\n".join(re.sub(r"\]\(\.\./\.\./", "](../", _demote(clean_md(x["text"]), 2).strip())
                           for x in fs) or "_none_"
    story = []
    for p in ("enum", "foothold", "privesc", "lateral"):
        body = _phase_story(d, p)
        if p == "enum" and st["hosts"]:
            web = "".join(f"\n\n![Web content of {o}]({path})" for o, path in figs["web"])
            body = "#### Hosts and services\n" + render_overview(st) \
                + ("\n\n#### Web content" + web if web else "") + ("\n\n" + body if body else "")
        if p == "lateral" and "`pivot" in _read(d / "logbook.md"):
            body = (body + "\n\n" if body else "") + "#### Host chain\n" + render_chain(d)
        if body.strip():
            story.append(f"### {PHASE_TITLES.get(p, 'Enumeration')}\n\n{body.strip()}")
    if figs.get("attack-path"):
        story.insert(0, "### Attack path\n\n![Attack path: per host what was found (findings coloured by "
                        f"severity), the access gained and the pivots between hosts]({figs['attack-path']})")
    app = ["### Hosts and services"]
    for h in st["hosts"]:
        app += ["", f"**{h['ip']}**" + (f" ({h['name']})" if h.get("name") else "")
                + (f" - {h['os']}" if h.get("os") else ""), "", render_ports(st, h)]
    if st["names"]:
        app += ["", "### Hostnames & subdomains", "", render_names(st)]
    creds = _norm_creds(st)
    if creds:
        app += ["", "### Credentials", "", "| Kind | User | Secret | Host |", "|---|---|---|---|"]
        app += [f"| {c['kind']} | {_cell(c.get('user'))} | {'`[hidden]`' if mask and c.get('secret') else _cell(c.get('secret'))} "
                f"| {_cell(c.get('host'))} |" for c in creds]
    if st.get("flags"):
        app += ["", "### Flags", ""] + [f"- **{x['name']}** ({x.get('host', '')}): "
                                         f"{'[hidden]' if mask else x['value']}" for x in st["flags"]]
    if st["commands"]:
        app += ["", "### Commands", "", render_commands(st)]
    cov = technique_coverage(st)
    if cov:
        app += ["", "### ATT&CK techniques", "", render_techniques(cov)]
    ev = evidence_files(d)
    if ev:
        app += ["", "### Evidence files", ""] + [f"- `{rel(d, p)}`" for p in ev]
    tl = [l for l in _read(d / "logbook.md").splitlines() if l.startswith("- ")]
    if tl:
        app += ["", "### Timeline", ""] + tl
    blocks = {"meta": "\n".join(meta), "scope": "\n".join(sc), "findings-summary": "\n".join(summ),
              "findings": findings, "walkthrough": "\n\n".join(story) or "_Write your steps in the phase docs; they appear here._",
              "appendix": "\n".join(app)}
    old = f.read_text()
    new = set_blocks(old, blocks)
    if mask:
        for s in _secrets(st):
            new = new.replace(s, "[hidden]") if len(s) >= 4 else new
    _write_if_changed(f, old, new)
    return f, fs

def cmd_report(args):
    """Fill 5-report/report.md from the docs and findings; optionally export it."""
    d = require_engagement()
    with locked(d):                         # not held for the HTML/PDF export below
        st = load_state(d)
        auto_ingest_scans(d, st)
        sync_docs(d, st)
        f, fs = build_report(d, st, mask=args.mask)
        log_event("report", f"updated {rel(d, f)}" + (" (masked)" if args.mask else ""))
    ok(f"Report updated: {rel(d, f)}")
    print(f"    {len(st['hosts'])} hosts, {len(fs)} findings, {len(st['vectors'])} leads, "
          f"{len(st['commands'])} recorded commands. Your own text in it is kept.")
    if args.html or args.pdf:
        html = export_html(d, f, st, mask=args.mask)
        ok(f"HTML: {rel(d, html)}")
        if args.pdf:
            pdf = export_pdf(d, html)
            if pdf:
                ok(f"PDF : {rel(d, pdf)}")
            else:
                warn("No PDF converter found (chromium, google-chrome, wkhtmltopdf or pandoc). "
                     f"Open {rel(d, html)} in a browser and print it to PDF.")

# --- figures: SVG drawn from the record, for the report -------------------------------
# The attack path (per host: what was found, the access gained, the pivots between hosts),
# the web content per site and the findings by severity. pentrail draws them itself
# (standard library only) into 5-report/figures/ on every 'pentrail report'; report.md
# links them and report.html carries them inline. Paths and titles can come from a
# target, so every text is escaped.
FIG_DIR = "figures"
FIG_NAMES = re.compile(r"^(?:attack-path|severity|web-[a-z0-9.-]+)\.svg$")
FIG_FONT = "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"
FIG_MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', 'DejaVu Sans Mono', monospace"
FIG_INK, FIG_MUTED, FIG_LINE, FIG_SOFT, FIG_ACCENT = "#1f2328", "#59636e", "#d1d9e0", "#f6f8fa", "#cf222e"
SEV_COLOUR = {"Critical": "#d1242f", "High": "#bc4c00", "Medium": "#9a6700", "Low": "#59636e", "Info": "#8c959f"}
STAGES = ("Reconnaissance", "Initial access", "Privilege escalation", "Lateral movement")
_FIG_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

def _fx(s):
    """Text for an SVG: terminal codes and control characters out, markup escaped."""
    import html as _h
    return _h.escape(_FIG_CTRL.sub("", _ESC_SEQ.sub("", str(s))), quote=True)

def _tw(s, size, mono=False):
    """About how wide s is in px, to fit it in a box without font metrics."""
    if mono:
        return len(s) * 0.6 * size
    narrow, wide = set("ilIjtfr.,:;|!'()[]{}/ 1"), set("mwMW@%")
    return size * sum(0.3 if c in narrow else 0.86 if c in wide else 0.64 if c.isupper() else 0.55 for c in s)

def _fit(s, size, width, mono=False):
    """s cut to fit width, ending in an ellipsis when it was cut."""
    if _tw(s, size, mono) <= width:
        return s
    while s and _tw(s + "…", size, mono) > width:
        s = s[:-1]
    return s.rstrip() + "…"

def _wrap(s, size, width, lines=2):
    """s over at most 'lines' lines of width px; the last line takes the rest, cut to fit."""
    words, out, cur = s.split(), [], ""
    for i, w in enumerate(words):
        t = f"{cur} {w}".strip()
        if _tw(t, size) <= width or not cur:
            cur = t
            continue
        out.append(cur)
        cur = " ".join(words[i:]) if len(out) == lines - 1 else w
        if len(out) == lines - 1:
            break
    out.append(cur)
    return [_fit(l, size, width) for l in out]

def _svg(w, h, body, title, defs=""):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
            f'role="img" aria-label="{_fx(title)}" font-family="{FIG_FONT}">\n'
            f"<title>{_fx(title)}</title>\n" + (f"<defs>{defs}</defs>\n" if defs else "")
            + f'<rect width="{w}" height="{h}" rx="8" fill="#ffffff" stroke="{FIG_LINE}"/>\n'
            + "\n".join(body) + "\n</svg>\n")

def _arrow_marker(mid, colour):
    return (f'<marker id="{mid}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
            f'orient="auto-start-reverse"><path d="M0,1 L9,5 L0,9 z" fill="{colour}"/></marker>')

def fig_severity(fs):
    """Findings by severity, as bars."""
    if not fs:
        return None
    counts = [(s, sum(1 for x in fs if x["sev"] == s)) for s in SEVERITIES]
    top = max(c for _, c in counts) or 1
    lab, bar, row = 96, 380, 28
    W, H = lab + bar + 70, 18 + row * len(counts) + 10
    body = []
    for i, (s, c) in enumerate(counts):
        y = 16 + i * row
        body.append(f'<text x="18" y="{y + 15}" font-size="12" fill="{FIG_INK}">{s}</text>')
        body.append(f'<rect x="{lab}" y="{y + 3}" width="{bar}" height="16" rx="3" fill="{FIG_SOFT}"/>')
        if c:
            body.append(f'<rect x="{lab}" y="{y + 3}" width="{max(6, round(bar * c / top))}" height="16" '
                        f'rx="3" fill="{SEV_COLOUR[s]}"/>')
        body.append(f'<text x="{lab + bar + 12}" y="{y + 15}" font-size="12" font-weight="600" '
                    f'fill="{FIG_INK if c else FIG_MUTED}">{c}</text>')
    return _svg(W, H, body, "Findings by severity: " + ", ".join(f"{c} {s}" for s, c in counts if c))

def _log_events(d):
    """The logbook as (time, kind, text), oldest first."""
    out = []
    for l in _read(d / "logbook.md").splitlines():
        m = re.match(r"^- (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)  `(\w+) *` ?(.*)$", l)
        if m:
            out.append(m.groups())
    return out

def _asset_host(st, asset):
    """The tracked host a finding's asset names (an IP, a name, host:port, a URL); else
    the host part of it."""
    a = (asset or "").strip().strip("`")
    host = (urlsplit(a).hostname or "") if "://" in a else re.split(r"[:/\s]", a)[0]
    h = _find_host(st, host)
    return h["ip"] if h else host

def attack_path(d, st, fs, clean=str):
    """What the record shows per host at each stage, for the attack path figure:
    (rows, pivots, more). A row is {host, name, owned, cells: [[(moment, kind, text,
    colour)] per stage]}; only hosts with more than reconnaissance get one, in the order
    the attack reached them; pivots are (from, to). A moment is (time, logbook line), so
    the order is exact even within one second."""
    cmds = {c["id"]: c for c in st["commands"]}
    events = _log_events(d)
    rows, pivots, access = {}, [], {}                   # access: host -> moment first entered
    NEVER = ("~", 0)
    def row(addr):
        h = _find_host(st, addr)
        key = h["ip"] if h else addr
        if key not in rows:
            rows[key] = {"host": key, "name": (h or {}).get("name", ""), "owned": bool(h and h["owned"]),
                         "cells": [[] for _ in STAGES], "t": NEVER}
        return rows[key]
    def add(r, stage, m, kind, text, colour):
        r["cells"][stage].append((m, kind, clean(text), colour))
        r["t"] = min(r["t"], m)
    def entered(r, m):
        access[r["host"]] = min(access.get(r["host"], NEVER), m)
    def phase_at(i):
        p = "enum"                                      # a project starts in enum
        for t, kind, text in events[:i]:
            if kind == "phase" and text.strip():
                p = text.split()[0]
        return p
    for i, (t, kind, text) in enumerate(events):
        m = (t, i)
        if kind == "flag":                              # "<name> on <host>: <value>"; never the value
            f = re.match(r"^(\S+) on (\S+):", text)
            if f and f.group(2) != "?":
                r = row(f.group(2))
                top = f.group(1).lower() in ("root", "system", "admin", "administrator")
                add(r, 2 if top else 1, m, "access", f"{f.group(1)} flag", FIG_ACCENT)
                entered(r, m)
        elif kind == "own":
            f = re.search(r"compromised (\S+)", text)
            if f:
                r = row(f.group(1))
                if not any(k == "access" for cell in r["cells"] for _, k, _, _ in cell):
                    add(r, 1, m, "access", "compromised", FIG_ACCENT)
                entered(r, m)
        elif kind == "pivot":
            f = re.match(r"^(\S+) -> (\S+)(?: \((.*)\))?", text)
            if f:
                a, b = row(f.group(1)), row(f.group(2))
                via = f": {f.group(3)}" if f.group(3) else ""
                add(a, 3, m, "pivot", f"to {b['host']}{via}", FIG_ACCENT)
                add(b, 1, m, "pivot", f"from {a['host']}{via}", FIG_ACCENT)
                entered(b, m)
                pivots.append((a["host"], b["host"]))
    def found(x, vec, c):
        """When a finding was found, and in which phase: the command that found it, else
        the logbook line of its lead or of the finding itself."""
        if c:
            return (c["ts"], -1), c.get("phase") or ""
        for i, (t, kind, text) in enumerate(events):
            if (vec and kind == "vector" and text.startswith(f"#{vec['id']} ")) or \
                    (kind == "finding" and text.split()[:1] == [x["id"]]):
                return (t, i), phase_at(i)
        return None, ""
    for x in fs:
        host = _asset_host(st, x["asset"])
        if not host:
            continue
        r = row(host)
        vec = next((v for v in st["vectors"] if v.get("finding") == x["id"]), None)
        m, phase = found(x, vec, cmds.get(vec.get("by")) if vec else None)
        # the tester's phase says it. In lateral, a finding on a host they pivoted from is
        # how they moved on; on any other host, one after it was entered is how they got
        # further on it.
        stage = 2 if phase == "privesc" else 1 if phase in ("enum", "foothold") or not m \
            else 3 if phase == "lateral" and any(src == r["host"] for src, _ in pivots) \
            else 2 if m > access.get(r["host"], NEVER) else 1
        add(r, stage, m or NEVER, "finding", f"{x['id']} {x['title']}", SEV_COLOUR.get(x["sev"], FIG_MUTED))
    for r in rows.values():
        h = _find_host(st, r["host"])
        if h and h["ports"]:
            ports = sorted(h["ports"], key=lambda p: p["port"])
            text = " · ".join(f"{p['port']} {p['service'] or '?'}" for p in ports[:5]) \
                + (f" · +{len(ports) - 5}" if len(ports) > 5 else "")
            first = min((cmds[p["by"]]["ts"] for p in ports if p.get("by") in cmds), default="")
            r["cells"][0].append(((first, -1), "recon", text, FIG_MUTED))
        for cell in r["cells"]:
            cell.sort(key=lambda c: c[0])
    order = sorted(rows.values(), key=lambda r: (r["t"], r["host"]))
    return order[:8], pivots, max(0, len(order) - 8)

def fig_attack_path(rows, pivots, more=0):
    """The attack path: a row per host, a column per stage, arrows from stage to stage and
    from host to host where you pivoted."""
    if not rows:
        return None
    M, CW, GAP, HEAD, PAD, FS, LH = 18, 172, 30, 40, 8, 11.5, 14
    W = 2 * M + len(STAGES) * CW + (len(STAGES) - 1) * GAP
    tx = lambda i: M + i * (CW + GAP)
    inner = CW - 2 * PAD - 26                         # text estimates run short on URLs
    body, curves, y = [], [], HEAD
    for i, s in enumerate(STAGES):
        body.append(f'<text x="{tx(i) + CW / 2}" y="26" text-anchor="middle" font-size="11" font-weight="600" '
                    f'letter-spacing="0.4" fill="{FIG_MUTED}">{_fx(s.upper())}</text>')
    body.append(f'<line x1="{M}" y1="{HEAD - 6}" x2="{W - M}" y2="{HEAD - 6}" stroke="{FIG_LINE}"/>')
    boxes = {}
    for r in rows:
        cells = []
        for chips in r["cells"]:
            items = [(kind, _wrap(text, FS, inner, 3 if kind == "finding" else 2), col)
                     for _, kind, text, col in chips[:6]]
            extra = len(chips) - len(items)
            h = sum(len(ls) * LH + 9 for _, ls, _ in items) + 6 * max(0, len(items) - 1) + (16 if extra else 0)
            cells.append((items, h, extra))
        ch = max(h for _, h, _ in cells) + 2 * PAD
        top = y + 26
        title = f'<tspan font-weight="700" fill="{FIG_INK}">{_fx(r["host"])}</tspan>'
        if r["name"] and r["name"] != r["host"]:
            title += f'<tspan fill="{FIG_MUTED}">  {_fx(r["name"])}</tspan>'
        if r["owned"]:
            title += f'<tspan fill="{FIG_ACCENT}" font-weight="600">  · compromised</tspan>'
        body.append(f'<text x="{M}" y="{y + 16}" font-size="13">{title}</text>')
        filled = [i for i, (items, _, _) in enumerate(cells) if items]
        for a, b in zip(filled, filled[1:]):
            yy = top + PAD + 12
            body.append(f'<line x1="{tx(a) + CW + 3}" y1="{yy}" x2="{tx(b) - 4}" y2="{yy}" stroke="{FIG_MUTED}" '
                        f'stroke-width="1.4" marker-end="url(#ap-step)"/>')
        for i, (items, h, extra) in enumerate(cells):
            if not items:
                continue
            x = tx(i)
            body.append(f'<rect x="{x}" y="{top}" width="{CW}" height="{h + 2 * PAD}" rx="6" fill="{FIG_SOFT}" '
                        f'stroke="{FIG_LINE}"/>')
            cy = top + PAD
            for kind, lines, col in items:
                hh = len(lines) * LH + 9
                body.append(f'<rect x="{x + PAD}" y="{cy}" width="{CW - 2 * PAD}" height="{hh}" rx="4" '
                            f'fill="#ffffff" stroke="{FIG_LINE}"/>')
                body.append(f'<rect x="{x + PAD}" y="{cy}" width="4" height="{hh}" rx="2" fill="{col}"/>')
                ink = FIG_MUTED if kind == "recon" else FIG_INK
                weight = ' font-weight="600"' if kind in ("access", "pivot") else ""
                for k, line in enumerate(lines):
                    body.append(f'<text x="{x + PAD + 11}" y="{cy + 15 + k * LH}" font-size="{FS}" '
                                f'fill="{ink}"{weight}>{_fx(line)}</text>')
                cy += hh + 6
            if extra:
                body.append(f'<text x="{x + PAD + 2}" y="{cy + 9}" font-size="10.5" fill="{FIG_MUTED}">'
                            f'+{extra} more</text>')
        boxes[r["host"]] = (top, ch, [h + 2 * PAD if items else 0 for items, h, _ in cells])
        y = top + ch + 30
    for a, b in pivots:                                 # behind the cells, through the gaps
        if a in boxes and b in boxes and a != b:
            ta, _, fa = boxes[a]
            tb, _, fb = boxes[b]
            src = 3 if fa[3] else max(i for i, f in enumerate(fa) if f)
            x1, x2 = tx(src) + CW / 2, tx(1) + CW / 2
            y1, y2 = ta + fa[src], tb - 2
            if tb < ta:                                 # back up to a host drawn earlier
                y1, y2 = ta, tb + (fb[1] or max(fb)) + 2
            bend = 24 if y2 > y1 else -24
            curves.append(f'<path d="M{x1},{y1} C{x1},{y1 + bend} {x2},{y2 - bend} {x2},{y2}" fill="none" '
                          f'stroke="{FIG_ACCENT}" stroke-width="1.6" stroke-dasharray="5 4" marker-end="url(#ap-pivot)"/>')
    H = y - 30 + (26 if more else 0) + M
    if more:
        body.append(f'<text x="{M}" y="{H - M}" font-size="11" fill="{FIG_MUTED}">+{more} more host(s): '
                    f'see the findings and the appendix</text>')
    defs = _arrow_marker("ap-step", FIG_MUTED) + _arrow_marker("ap-pivot", FIG_ACCENT)
    return _svg(W, H, curves + body, "Attack path: " + " -> ".join(r["host"] for r in rows), defs)

_STATUS_COLOUR = ((200, 300, "#1a7f37"), (300, 400, "#0969da"), (400, 500, "#9a6700"), (500, 600, "#d1242f"))

def web_sites(st, fs):
    """The web paths pentrail recorded, per site: {origin: {path: (status, [(badge, colour)])}};
    a badge is a finding (F01, coloured by severity) or a lead (#5) about that path."""
    sites = {}
    for w in st["web"]:
        u = w["url"]
        if "://" in u:
            p = urlsplit(u)
            origin, path = f"{p.scheme}://{p.netloc}".lower(), p.path or "/"
        else:
            origin, path = f"http://{w['host']}".lower(), u if u.startswith("/") else "/" + u
        cur = sites.setdefault(origin, {}).get(path)
        sites[origin][path] = (w.get("status") or (cur or (None,))[0], [])
    def mark(url, badge, colour):
        p = urlsplit(url)
        origin = f"{p.scheme}://{p.netloc}".lower()
        if origin in sites:
            path = p.path or "/"
            status, badges = sites[origin].get(path, (None, []))
            sites[origin][path] = (status, badges + [(badge, colour)])
    for x in fs:                                        # the URLs in its asset, title or lead
        vec = next((v for v in st["vectors"] if v.get("finding") == x["id"]), {})
        text = " ".join((x["asset"] or "", x["title"], vec.get("desc", "")))
        for url in sorted(set(u.rstrip(".,") for u in re.findall(r"https?://[^\s|`)<>]+", text))):
            mark(url, x["id"], SEV_COLOUR.get(x["sev"], FIG_MUTED))
    for v in st["vectors"]:
        if v["status"] != "dead" and not v.get("finding"):
            for url in re.findall(r"https?://[^\s)<>]+", v["desc"]):
                mark(url.rstrip(".,"), f"#{v['id']}", FIG_MUTED)
    return sites

def fig_web_map(origin, paths, clean=str):
    """One site as a tree of the paths found, with status codes and the findings and leads
    on them. Long lists keep what has a badge or a status worth reading, shallow first."""
    MAX = 24
    static = re.compile(r"\.(?:css|js|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot)$", re.I)
    tree = {}
    for path, (status, badges) in paths.items():
        parts = [p for p in path.split("/") if p]
        node = tree
        for i, part in enumerate(parts):
            node = node.setdefault(part, {"_": None, "_b": [], "_k": {}})
            if i == len(parts) - 1:
                node["_"], node["_b"] = status, badges
            node = node["_k"]
        if not parts:
            tree.setdefault("", {"_": status, "_b": badges, "_k": {}})
    rows = []                                           # (depth, name, status, badges, is_dir, path)
    def walk(nodes, depth, prefix):
        for name in sorted(k for k in nodes if k):
            n = nodes[name]
            rows.append([depth, name + ("/" if n["_k"] else ""), n["_"], n["_b"], prefix + "/" + name])
            walk(n["_k"], depth + 1, prefix + "/" + name)
    root = tree.get("", {"_": None, "_b": []})
    walk(tree, 1, "")
    def rank(r):                                        # badges first, static files last
        st_ = r[2] or 0
        cls = 0 if r[3] else 4 if static.search(r[4]) else \
            1 if 200 <= st_ < 300 or st_ in (401, 403) else 2 if 300 <= st_ < 400 else 3
        return (cls, r[0], r[4])
    keep = set(map(lambda r: r[4], sorted(rows, key=rank)[:MAX]))
    for r in list(rows):                                # a kept path keeps its parents
        if r[4] in keep:
            parts = r[4].split("/")
            keep.update("/".join(parts[:i]) for i in range(2, len(parts)))
    shown = [r for r in rows if r[4] in keep]
    hidden = len(rows) - len(shown)
    RH, M, W = 22, 18, 720
    sx = W - M - 190                                    # status column; badges after it
    H = 58 + RH * (len(shown) + 1) + (RH if hidden else 0) + M
    body = [f'<text x="{M}" y="28" font-size="14" font-weight="700" fill="{FIG_INK}">{_fx(clean(origin))}</text>',
            f'<text x="{W - M}" y="28" text-anchor="end" font-size="11" fill="{FIG_MUTED}">'
            f'{len(rows)} path(s) recorded' + (f", {len(shown)} shown" if hidden else "") + '</text>',
            f'<line x1="{M}" y1="40" x2="{W - M}" y2="40" stroke="{FIG_LINE}"/>']
    def pill(x, y, status):
        col = next((c for lo, hi, c in _STATUS_COLOUR if status and lo <= status < hi), FIG_MUTED)
        return (f'<rect x="{x}" y="{y - 12}" width="38" height="17" rx="8.5" fill="#ffffff" stroke="{col}"/>'
                f'<text x="{x + 19}" y="{y}" text-anchor="middle" font-size="10.5" font-weight="600" fill="{col}">'
                f'{status or "?"}</text>')
    def badges(x, y, bs):
        out = []
        for text, col in bs[:4]:
            w = _tw(text, 10.5) + 14
            filled = text.startswith("F")
            out.append(f'<rect x="{x}" y="{y - 12}" width="{w}" height="17" rx="3" fill="{col if filled else "#ffffff"}" '
                       f'stroke="{col}"/><text x="{x + w / 2}" y="{y}" text-anchor="middle" font-size="10.5" '
                       f'font-weight="600" fill="{"#ffffff" if filled else col}">{_fx(text)}</text>')
            x += w + 5
        return "".join(out)
    y0 = 62
    body.append(f'<text x="{M}" y="{y0}" font-size="12" font-family="{FIG_MONO}" fill="{FIG_INK}">/</text>')
    if root.get("_") or root.get("_b"):
        body.append(pill(sx, y0, root.get("_")) + badges(sx + 46, y0, root.get("_b", [])))
    last_at = {}                                        # depth -> y of the last row drawn at it
    for i, (depth, name, status, bs, path) in enumerate(shown):
        y = y0 + RH * (i + 1)
        x = M + 6 + (depth - 1) * 18
        parent_y = last_at.get(depth - 1, y0)
        body.append(f'<path d="M{x},{parent_y + 5} V{y - 4} H{x + 10}" fill="none" stroke="{FIG_LINE}" stroke-width="1.2"/>')
        last_at[depth] = y
        for k in [k for k in last_at if k > depth]:
            del last_at[k]
        label = _fit(clean(name), 12, sx - (x + 14) - 12, mono=True)
        ink = FIG_INK if (status and status < 400) or bs else FIG_MUTED
        body.append(f'<text x="{x + 14}" y="{y}" font-size="12" font-family="{FIG_MONO}" fill="{ink}">{_fx(label)}</text>')
        if status or bs:
            body.append(pill(sx, y, status) + badges(sx + 46, y, bs))
    if hidden:
        body.append(f'<text x="{M + 6}" y="{y0 + RH * (len(shown) + 1)}" font-size="11" fill="{FIG_MUTED}">'
                    f'+{hidden} more path(s), static files first: 1-enum/enum.md lists them all</text>')
    return _svg(W, H, body, f"Web content of {clean(origin)}: {len(rows)} path(s)")

def write_figures(d, st, fs, secrets=()):
    """Draw the report's figures into 5-report/figures/: {'severity': path, 'attack-path':
    path, 'web': [(origin, path)]}, paths relative to the report. Figures pentrail made
    before are replaced; other files there are left alone."""
    out = phase_dir(d, "report") / FIG_DIR
    def clean(s):
        s = redact_text(str(s))[0]
        for x in secrets:
            if len(x) >= 4:
                s = s.replace(x, "[hidden]")
        return s
    figs = {"web": []}
    drawn = {}
    sev = fig_severity(fs)
    if sev:
        drawn["severity.svg"] = sev
    rows, pivots, more = attack_path(d, st, fs, clean)
    ap = fig_attack_path(rows, pivots, more)
    if ap:
        drawn["attack-path.svg"] = ap
    sites = web_sites(st, fs)
    for origin in sorted(sites, key=lambda o: (-len(sites[o]), o))[:6]:
        name = "web-" + re.sub(r"[^a-z0-9.]+", "-", origin.replace("://", "-")).strip("-") + ".svg"
        drawn[name] = fig_web_map(origin, sites[origin], clean)
        figs["web"].append((origin, f"{FIG_DIR}/{name}"))
    if out.is_dir():
        for f in out.iterdir():
            if FIG_NAMES.match(f.name) and f.name not in drawn:
                f.unlink()
    if drawn:
        out.mkdir(parents=True, exist_ok=True)
    for name, svg in drawn.items():
        _write_if_changed(out / name, _read(out / name), svg)
    figs.update({n[:-4]: f"{FIG_DIR}/{n}" for n in drawn if not n.startswith("web-")})
    return figs

_FIG_IMG = re.compile(r'<p><img alt="([^"]*)" src="(figures/[A-Za-z0-9._-]+\.svg'
                      r'|\.\./[0-9]-[a-z]+/evidence/[A-Za-z0-9._-]+\.(?:svg|png))"></p>')

def inline_figures(html, base, secrets=()):
    """report.html carries pentrail's figures and the screenshots in the findings inline,
    so the one file is the whole report. Only files in the project's figures and
    evidence folders are taken in. With secrets (a masked report), a screenshot is drawn
    again from its text with them hidden; one without text (a browser page) is left out."""
    def sub(m):
        f = (base / m.group(2)).resolve()
        project = base.resolve().parent
        if not f.is_file() or project not in f.parents or \
                (f.parent.name == FIG_DIR and not FIG_NAMES.match(f.name)):
            return m.group(0)
        if secrets and f.parent.name != FIG_DIR:
            txt = f.with_suffix(".txt")
            if not txt.is_file():
                return f'<p class="masked"><em>{m.group(1)}: left out of the masked report</em></p>'
            text = txt.read_text(errors="replace")
            for x in secrets:
                if len(x) >= 4:
                    text = text.replace(x, "[hidden]")
            pic = term_svg(term_screen(text, f.stem, "", "masked"))
            return f'<figure class="fig">{pic}<figcaption>{m.group(1)}</figcaption></figure>'
        if f.suffix == ".png":
            data = base64.b64encode(f.read_bytes()).decode()
            pic = f'<img alt="{m.group(1)}" src="data:image/png;base64,{data}">'
        else:
            pic = f.read_text()
        return f'<figure class="fig">{pic}<figcaption>{m.group(1)}</figcaption></figure>'
    return _FIG_IMG.sub(sub, html)

# --- terminal screenshots: pentrail draws them itself -----------------------------------
# A shot becomes a picture of a terminal: the tool's own colours, the command at a prompt,
# a header (project, label, time, who) and the reason as a caption. Lines can be marked:
# red for what matters, green for what worked, grey for noise; long output is cut down to
# the start, the marked lines and the end (the full text stays in the .txt). The SVG is
# always made; the PNG (for platforms that only take images) is drawn with a console font
# the system has (Terminus, from console-setup), so no X server, browser or extra tool.
TERM_COLS, TERM_ROWS = 120, 60
TERM_BG, TERM_FG, TERM_HEAD, TERM_EDGE = "#0f141c", "#d8dee9", "#171e2b", "#2a3446"
TERM_MUTED, TERM_DIM, TERM_PROMPT = "#8b95a8", "#5c677d", "#7fb4ff"
ANSI16 = ("#1c2230", "#ff6b6b", "#7ed491", "#f2c45a", "#6cb6ff", "#c792ea", "#5fd7d0", "#c7ccd6",
          "#5c677d", "#ff8f8f", "#a3e6b0", "#ffd98a", "#94caff", "#dbb1f5", "#8ae8e2", "#ffffff")
TERM_MARKS = {"mark": ("#ff6b6b", "#3a1d24"), "ok": ("#7ed491", "#17301f")}     # (bar, row tint)
TERM_FONT_DIRS = ("/usr/share/consolefonts", "/usr/share/kbd/consolefonts", "/usr/lib/kbd/consolefonts")
TERM_FONTS = ("Uni2-Terminus{b}20x10", "Lat15-Terminus{b}20x10", "Uni2-Terminus{b}16", "Lat15-Terminus{b}16")
_TERM_ESC = re.compile(r"(\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[PX^_][^\x1b]*\x1b\\"
                       r"|\x1b[()][0-9A-Za-z]|\x1b[@-Z\\-_]|[\r\b\t\n])")

def _xterm256(n):
    if n < 16:
        return ANSI16[n]
    if n < 232:
        n -= 16
        step = lambda v: 0 if v == 0 else 55 + 40 * v
        return "#%02x%02x%02x" % (step(n // 36), step(n // 6 % 6), step(n % 6))
    v = 8 + 10 * (n - 232)
    return "#%02x%02x%02x" % (v, v, v)

def _sgr(params, s):
    """Apply one SGR sequence (colours, bold, dim, underline, reverse) to the state s."""
    ps = [int(p) if p.isdigit() else 0 for p in re.split(r"[;:]", params)] if params else [0]
    i = 0
    while i < len(ps):
        p = ps[i]
        if p == 0:
            s.update(fg=None, bg=None, bold=False, dim=False, ul=False, rev=False)
        elif p in (1, 2, 4, 7):
            s[{1: "bold", 2: "dim", 4: "ul", 7: "rev"}[p]] = True
        elif p == 22:
            s["bold"] = s["dim"] = False
        elif p in (24, 27):
            s["ul" if p == 24 else "rev"] = False
        elif 30 <= p <= 37 or 90 <= p <= 97:
            s["fg"] = ANSI16[p - 30 if p < 90 else p - 82]
        elif 40 <= p <= 47 or 100 <= p <= 107:
            s["bg"] = ANSI16[p - 40 if p < 100 else p - 92]
        elif p in (39, 49):
            s["fg" if p == 39 else "bg"] = None
        elif p in (38, 48) and i + 2 < len(ps) and ps[i + 1] == 5:
            s["fg" if p == 38 else "bg"] = _xterm256(min(255, ps[i + 2]))
            i += 2
        elif p in (38, 48) and i + 4 < len(ps) and ps[i + 1] == 2:
            s["fg" if p == 38 else "bg"] = "#%02x%02x%02x" % tuple(min(255, v) for v in ps[i + 2:i + 5])
            i += 4
        i += 1

def term_lines(text):
    """Terminal text as lines of (char, style) cells, style = (fg, bg, bold, dim, underline):
    SGR colours kept, other escapes dropped, \\r rewrites the line (progress bars), tabs
    to the next stop of 8."""
    s = dict(fg=None, bg=None, bold=False, dim=False, ul=False, rev=False)
    lines, cur, col = [], [], 0
    def style():
        fg, bg = (s["bg"] or TERM_BG, s["fg"] or TERM_FG) if s["rev"] else (s["fg"], s["bg"])
        return (fg, bg, s["bold"], s["dim"], s["ul"])
    def put(ch):
        nonlocal col
        if col < len(cur):
            cur[col] = (ch, style())
        else:
            cur.extend([(" ", (None, None, False, False, False))] * (col - len(cur)) + [(ch, style())])
        col += 1
    for part in _TERM_ESC.split(text):
        if not part:
            continue
        if part == "\n":
            lines.append(cur)
            cur, col = [], 0
        elif part == "\r":
            col = 0
        elif part == "\b":
            col = max(0, col - 1)
        elif part == "\t":
            for _ in range(8 - col % 8):
                put(" ")
        elif part.startswith("\x1b"):
            if part.startswith("\x1b[") and part.endswith("m"):
                _sgr(part[2:-1], s)
        else:
            for ch in part:
                if ch >= " " and ch != "\x7f":
                    put(ch)
    if cur:
        lines.append(cur)
    while lines and not "".join(c for c, _ in lines[-1]).strip():
        lines.pop()
    return lines

TERM_LINE_CELLS = TERM_COLS * 3             # one line is drawn on three rows at most

def _term_plain(line):
    """A raw line as it reads on screen, to match marks against: escapes out, and a
    carriage return writes over the line from its start (progress bars)."""
    out = ""
    for part in _ESC_SEQ.sub("", line).split("\r"):
        out = part + out[len(part):]
    return out

def term_screen(text, title="", right="", caption="", marks=(), keep=TERM_ROWS, full=""):
    """What a screenshot shows: {title, right, caption, cols, rows: [(cells, mark)]}.
    marks are (kind, pattern) with kind mark (red), ok (green) or dim (grey); the first
    kind that matches a line wins. Past 'keep' lines, the screenshot keeps the start,
    the marked lines with two around each, and the end. Only the lines it draws are
    parsed, and a line takes three rows at most, so a huge output costs little."""
    raw = text.split("\n")
    while raw and not _term_plain(raw[-1]).strip():
        raw.pop()
    plain = [_term_plain(line) for line in raw]
    kinds = [next((kind for order in ("mark", "ok", "dim") for kind, rx in marks if kind == order and rx.search(t)), "")
             for t in plain]
    show = set(range(len(raw)))
    if len(raw) > keep:
        hot = [i for i, k in enumerate(kinds) if k in ("mark", "ok")]
        show = set(range(min(len(raw), 12 if hot else keep - 8))) | set(range(len(raw) - 6, len(raw)))
        for i in hot:
            if len(show) >= keep:
                break
            show.update(range(max(0, i - 2), min(len(raw), i + 3)))
    muted = (TERM_DIM, None, False, False, False)
    def note_row(text):
        return ([(ch, muted) for ch in text[:TERM_COLS]], "gap")
    rows, last = [], -1
    for i in sorted(show):
        if i > last + 1:
            gap = f"··· {i - last - 1} line(s) not shown"
            tail = f": all of it in {full} ···" if full else " ···"
            rows.append(note_row(gap + tail if len(gap + tail) <= TERM_COLS else gap + " ···"))
        line = raw[i]
        if len(line) > TERM_LINE_CELLS * 4:                      # escapes count too: cut long before parsing
            line = re.sub(r"\x1b[^A-Za-z~\\]*$", "", line[:TERM_LINE_CELLS * 4])
        parsed = term_lines(line)
        cells = parsed[0] if parsed else []
        if i == 0 and plain[0].startswith("$ "):                 # the command, at a prompt
            cells = [("$", (TERM_PROMPT, None, True, False, False)), (" ", (None, None, False, False, False))] + \
                [(ch, (TERM_FG, None, True, False, False)) for ch, _ in cells[2:]]
        if kinds[i] == "dim":
            cells = [(ch, (TERM_DIM, st[1], st[2], False, st[4])) for ch, st in cells]
        if len(plain[i]) > TERM_LINE_CELLS:
            cells = cells[:TERM_LINE_CELLS - 30] + [(ch, muted) for ch in f" … {len(plain[i]) - TERM_LINE_CELLS + 30} more characters"]
        for k in range(0, max(1, len(cells)), TERM_COLS):        # long lines wrap, as in a terminal
            rows.append((cells[k:k + TERM_COLS], kinds[i]))
        last = i
    if last < len(raw) - 1:
        rows.append(note_row(f"··· {len(raw) - 1 - last} more"))
    cols = max([60, len(title) + len(right) + 4] + [len(c) for c, _ in rows])
    return {"title": title, "right": right, "caption": caption, "cols": min(TERM_COLS, cols), "rows": rows}

def _term_runs(cells):
    """Cells grouped into runs of one style: [(start column, text, style)]."""
    runs = []
    for i, (ch, st) in enumerate(cells):
        if runs and runs[-1][2] == st:
            runs[-1][1].append(ch)
        else:
            runs.append((i, [ch], st))
    return [(i, "".join(t), st) for i, t, st in runs]

def term_svg(sc):
    """The screenshot as SVG: a dark terminal window, sharp at any size."""
    cw, lh, px, head = 7.83, 18, 18, 34
    cap = 30 if sc["caption"] else 0
    W = round(2 * px + sc["cols"] * cw)
    H = head + 12 + lh * len(sc["rows"]) + 12 + cap
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" '
           f'aria-label="{_fx(sc["title"])}" font-family="{FIG_MONO}" font-size="13">',
           f'<title>{_fx(sc["title"] + (": " + sc["caption"] if sc["caption"] else ""))}</title>',
           f'<rect width="{W}" height="{H}" rx="9" fill="{TERM_BG}" stroke="{TERM_EDGE}"/>',
           f'<path d="M0,9 a9,9 0 0 1 9,-9 H{W - 9} a9,9 0 0 1 9,9 V{head} H0 z" fill="{TERM_HEAD}"/>',
           f'<line x1="0" y1="{head}" x2="{W}" y2="{head}" stroke="{TERM_EDGE}"/>',
           f'<text x="{px}" y="22" fill="{TERM_MUTED}" font-family="{FIG_FONT}" font-size="12">{_fx(sc["title"])}</text>',
           f'<text x="{W - px}" y="22" text-anchor="end" fill="{TERM_MUTED}" font-family="{FIG_FONT}" '
           f'font-size="12">{_fx(sc["right"])}</text>']
    y0 = head + 12
    for n, (cells, mark) in enumerate(sc["rows"]):
        top = y0 + n * lh
        if mark in TERM_MARKS:
            bar, tint = TERM_MARKS[mark]
            out.append(f'<rect x="1" y="{top}" width="{W - 2}" height="{lh}" fill="{tint}"/>'
                       f'<rect x="1" y="{top}" width="3" height="{lh}" fill="{bar}"/>')
        texts = []
        for col, text, (fg, bg, bold, dim, ul) in _term_runs(cells):
            x = round(px + col * cw, 2)
            if bg:
                out.append(f'<rect x="{x}" y="{top}" width="{round(len(text) * cw, 2)}" height="{lh}" fill="{bg}"/>')
            if text.strip():
                attrs = f' fill="{fg or TERM_FG}"' + (' font-weight="700"' if bold else "") \
                    + (' opacity="0.6"' if dim else "") + (' text-decoration="underline"' if ul else "")
                texts.append(f'<tspan x="{x}"{attrs}>{_fx(text)}</tspan>')
        if texts:
            out.append(f'<text y="{top + 13}" xml:space="preserve">{"".join(texts)}</text>')
    if sc["caption"]:
        y = H - cap
        out.append(f'<line x1="0" y1="{y}" x2="{W}" y2="{y}" stroke="{TERM_EDGE}"/>'
                   f'<text x="{px}" y="{y + 19}" fill="{TERM_MUTED}" font-family="{FIG_FONT}" font-size="12">'
                   f'{_fx(_fit(sc["caption"], 12, W - 2 * px))}</text>')
    return "\n".join(out) + "\n</svg>\n"

def term_font_file():
    """The console font a PNG would be drawn with, without reading it (None: SVG only)."""
    return next((f for d in TERM_FONT_DIRS for name in TERM_FONTS
                 for f in [Path(d) / (name.format(b="") + ".psf.gz")] if f.is_file()), None)

def termshot_main(argv):
    """'pentrail _termshot <txt> [title right caption]': auto_shot's picture, drawn in the
    background after the capture's prompt is back; termshot where there is no font."""
    txt = Path(argv[0])
    title, right, caption = (list(argv[1:4]) + ["", "", ""])[:3]
    pic = write_termshot(txt, title, right, caption)
    renderer = CFG.get("termshot_cmd", "termshot")
    if (pic is None or pic.suffix != ".png") and shutil.which(renderer):
        try:
            subprocess.run([renderer, "-f", str(txt.with_suffix(".png")), "--", "cat", str(txt)],
                           capture_output=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired):
            pass
    return 0

@functools.lru_cache(maxsize=4)
def term_font(bold=False):
    """A console font as (width, height, glyphs, {char: glyph}), or None: Terminus from
    console-setup when it is there (PSF1 or PSF2, read with the standard library)."""
    import gzip
    import struct
    for d in TERM_FONT_DIRS:
        for name in TERM_FONTS:
            f = Path(d) / (name.format(b="Bold" if bold else "") + ".psf.gz")
            try:
                b = gzip.open(f).read()
            except OSError:
                continue
            if b[:4] == b"\x72\xb5\x4a\x86":
                _, _, hdr, flags, n, size, h, w = struct.unpack("<8I", b[:32])
                glyphs = [b[hdr + i * size:hdr + (i + 1) * size] for i in range(n)]
                table, umap = b[hdr + n * size:], {}
                if flags & 1:
                    for i, entry in enumerate(table.split(b"\xff")[:n]):
                        for ch in entry.split(b"\xfe")[0].decode("utf-8", "ignore"):
                            umap.setdefault(ch, i)
            elif b[:2] == b"\x36\x04":
                mode, h, w = b[2], b[3], 8
                n = 512 if mode & 1 else 256
                glyphs = [b[4 + i * h:4 + (i + 1) * h] for i in range(n)]
                umap, pos, i = {}, 4 + n * h, 0
                while mode & 6 and pos + 1 < len(b) and i < n:
                    u = b[pos] | b[pos + 1] << 8
                    pos += 2
                    if u == 0xFFFF:
                        i += 1
                    elif u < 0xFFFE:
                        umap.setdefault(chr(u), i)
            else:
                continue
            if "A" in umap or not umap:
                return w, h, glyphs, umap or {chr(i): i for i in range(min(n, 256))}
    return None

def term_png(sc):
    """The screenshot as PNG bytes, drawn with the console font; None without one."""
    import struct
    import zlib
    fonts = {False: term_font(False), True: term_font(True) or term_font(False)}
    if not fonts[False]:
        return None
    cw, ch, _, _ = fonts[False]
    px, head, rad = 18, ch + 16, 9
    cap = ch + 14 if sc["caption"] else 0
    W = 2 * px + sc["cols"] * cw
    H = head + 12 + ch * len(sc["rows"]) + 12 + cap
    rgb = lambda c: bytes(int(c[i:i + 2], 16) for i in (1, 3, 5)) + b"\xff"
    rows = [bytearray(rgb(TERM_BG) * W) for _ in range(H)]
    def fill(x, y, w, h, colour):
        px_ = rgb(colour)
        for r in range(max(0, y), min(H, y + h)):
            rows[r][x * 4:(x + w) * 4] = px_ * w
    cache = {}
    def glyph(c, fg, bg, bold):
        key = (c, fg, bg, bold)
        if key not in cache:
            w, h, glyphs, umap = fonts[bold]
            g = glyphs[umap.get(c, umap.get("?", 0))]
            bpr, f, b = (w + 7) // 8, rgb(fg), rgb(bg)
            cache[key] = [b"".join(f if int.from_bytes(g[r * bpr:(r + 1) * bpr], "big") >> (bpr * 8 - 1 - x) & 1
                                   else b for x in range(w)) for r in range(h)]
        return cache[key]
    def text(x, y, s, fg, bg, bold=False):
        for i, c in enumerate(s):
            if x + (i + 1) * cw > W:                         # never past the right edge: rows keep their width
                break
            for r, line in enumerate(glyph(c, fg, bg, bold)):
                if 0 <= y + r < H:
                    rows[y + r][(x + i * cw) * 4:(x + (i + 1) * cw) * 4] = line
    fill(0, 0, W, head, TERM_HEAD)
    fill(0, head, W, 1, TERM_EDGE)
    title, right = sc["title"], sc["right"]
    room = sc["cols"] - len(right) - 3
    text(px, (head - ch) // 2, title if len(title) <= room else title[:room - 1] + "…", TERM_MUTED, TERM_HEAD)
    text(W - px - len(right) * cw, (head - ch) // 2, right, TERM_MUTED, TERM_HEAD)
    y0 = head + 12
    for n, (cells, mark) in enumerate(sc["rows"]):
        top = y0 + n * ch
        rowbg = TERM_BG
        if mark in TERM_MARKS:
            bar, rowbg = TERM_MARKS[mark]
            fill(1, top, W - 2, ch, rowbg)
            fill(1, top, 3, ch, bar)
        for col, run, (fg, bg, bold, dim, ul) in _term_runs(cells):
            colour = fg or TERM_FG
            if dim:                                         # half way to the background
                colour = "#%02x%02x%02x" % tuple((int(colour[i:i + 2], 16) + int(TERM_BG[i:i + 2], 16)) // 2
                                                 for i in (1, 3, 5))
            text(px + col * cw, top, run, colour, bg or rowbg, bold)
            if ul:
                fill(px + col * cw, top + ch - 2, len(run) * cw, 1, colour)
    if sc["caption"]:
        y = H - cap
        fill(0, y, W, 1, TERM_EDGE)
        c = sc["caption"]
        room = sc["cols"]
        text(px, y + (cap - ch) // 2, c if len(c) <= room else c[:room - 1] + "…", TERM_MUTED, TERM_BG)
    for x0, y0_, dx, dy in ((0, 0, 1, 1), (W - 1, 0, -1, 1), (0, H - 1, 1, -1), (W - 1, H - 1, -1, -1)):
        for i in range(rad):                                # round corners, see-through outside
            for j in range(rad):
                if (rad - i - 0.5) ** 2 + (rad - j - 0.5) ** 2 > rad * rad:
                    x, y = x0 + dx * i, y0_ + dy * j
                    rows[y][x * 4:x * 4 + 4] = b"\x00\x00\x00\x00"
    raw = b"".join(b"\x00" + bytes(r) for r in rows)
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", W, H, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))

def write_termshot(txt, title="", right="", caption="", marks=()):
    """Draw the .txt evidence as <same name>.svg and, with a console font, .png. Returns
    the picture to point at (the PNG when there is one), or None when neither was made."""
    try:
        sc = term_screen(txt.read_text(errors="replace"), title, right, caption, marks, full=txt.name)
        svg = txt.with_suffix(".svg")
        svg.write_text(term_svg(sc))
        png = term_png(sc)
        if png:
            txt.with_suffix(".png").write_bytes(png)
            return txt.with_suffix(".png")
        return svg
    except (OSError, ValueError, IndexError, MemoryError) as e:
        warn(f"Could not draw the screenshot ({e}); the text evidence is kept.")
        return None

# --- browser: log in by hand, keep the tokens, screenshot what settles --------------------
# 'pentrail browser <url>' opens Firefox with a fresh profile inside the project and
# drives it over WebDriver BiDi (the W3C protocol, a WebSocket spoken with the standard
# library). Every request a page makes stops at pentrail first: in scope (or your own
# machine, or a host you --allow, such as a single sign-on page) it goes on; anything
# else is blocked in strict mode, as the scope guard does for commands. While you log in,
# pentrail keeps what it sees on in-scope hosts: bearer tokens and JWTs in requests, auth
# cookies (HttpOnly too), tokens a page stores, the paths a page calls, and a screenshot
# whenever a page settles. Tokens become credentials (an assistant only sees them masked)
# that 'shot' fills in without showing them: -H 'Authorization: Bearer {{jwt}}'.
BROWSERS = ("firefox-esr", "firefox")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
AUTH_COOKIE = re.compile(r"sess|^sid$|token|auth|jwt|login|remember|jsession|phpsess|laravel|asp\.net", re.I)
TOKEN_PLACEHOLDER = re.compile(r"\{\{(jwt|bearer|cookie)(?::([A-Za-z0-9._:-]+))?\}\}")
_STATIC_URL = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp4|webm)(?:[?#]|$)", re.I)
_URL_SECRET = re.compile(r"([?&#;](?:access_token|id_token|refresh_token|token|auth|jwt|code|session|sessionid|sid"
                         r"|key|apikey|api_key|password|passwd|pass|secret|signature|sig)=)([^&#\s]+)", re.I)

def url_clean(url):
    """A URL as pentrail prints and keeps it: token-like query values and JWTs hidden."""
    return JWT_RE.sub("[jwt]", _URL_SECRET.sub(lambda m: m.group(1) + "[secret]", url))
FIREFOX_PREFS = {
    "browser.shell.checkDefaultBrowser": False, "browser.startup.homepage_override.mstone": "ignore",
    "browser.aboutwelcome.enabled": False, "browser.startup.page": 0, "browser.newtabpage.enabled": False,
    "datareporting.policy.dataSubmissionEnabled": False, "datareporting.healthreport.uploadEnabled": False,
    "toolkit.telemetry.enabled": False, "app.update.enabled": False, "app.normandy.enabled": False,
    "browser.safebrowsing.malware.enabled": False, "browser.safebrowsing.phishing.enabled": False,
    "browser.safebrowsing.downloads.enabled": False, "network.captive-portal-service.enabled": False,
    "network.connectivity-service.enabled": False, "extensions.pocket.enabled": False,
    "browser.region.update.enabled": False, "signon.rememberSignons": False,
    "browser.tabs.warnOnClose": False, "remote.active-protocols": 1,
}

class WebSocket:
    """A small WebSocket client (RFC 6455) for the browser: masked text frames out;
    text, ping and close in. recv(timeout) gives None when nothing came."""
    def __init__(self, url, timeout=15):
        import socket
        u = urlsplit(url)
        self.sock = socket.create_connection((u.hostname, u.port or 80), timeout=timeout)
        self.buf = bytearray()
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((f"GET {u.path or '/'} HTTP/1.1\r\nHost: {u.hostname}:{u.port}\r\n"
                           "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                           f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise OSError("the browser closed the connection during the handshake")
            self.buf += chunk
        head, _, rest = bytes(self.buf).partition(b"\r\n\r\n")
        self.buf = bytearray(rest)
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        if b" 101 " not in head.split(b"\r\n", 1)[0] + b" " or accept not in head:
            raise OSError("no WebSocket answer from the browser")

    def send(self, data, opcode=1):
        import struct
        data = data.encode() if isinstance(data, str) else bytes(data)
        n = len(data)
        head = bytes([0x80 | opcode]) + (bytes([0x80 | n]) if n < 126 else
                                         bytes([0x80 | 126]) + struct.pack(">H", n) if n < 65536 else
                                         bytes([0x80 | 127]) + struct.pack(">Q", n))
        mask = os.urandom(4)
        body = (int.from_bytes(data, "big") ^ int.from_bytes((mask * (n // 4 + 1))[:n], "big")).to_bytes(n, "big") \
            if n else b""
        self.sock.sendall(head + mask + body)

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(max(65536, n - len(self.buf)))
            if not chunk:
                raise EOFError("the browser closed the connection")
            self.buf += chunk
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def recv(self, timeout=None):
        import socket
        import struct
        msg = b""
        while True:
            if not self.buf and not msg:                # wait for a message, at most 'timeout'
                self.sock.settimeout(None if timeout is None else max(0.01, timeout))
                try:
                    chunk = self.sock.recv(65536)
                except (socket.timeout, BlockingIOError):
                    return None
                if not chunk:
                    raise EOFError("the browser closed the connection")
                self.buf += chunk
            self.sock.settimeout(30)                    # a message that started arrives whole
            b0, b1 = self._read(2)
            op, n = b0 & 0x0F, b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            mask = self._read(4) if b1 & 0x80 else None
            data = self._read(n)
            if mask:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if op == 8:
                raise EOFError("the browser closed the connection")
            if op == 9:
                self.send(data, 10)
            elif op in (0, 1, 2):
                msg += data
                if b0 & 0x80:
                    return msg.decode("utf-8", "replace")

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

class Bidi:
    """WebDriver BiDi over a WebSocket: send() without waiting, call() for an answer;
    events that arrive meanwhile wait in a queue for next_event()."""
    def __init__(self, ws):
        self.ws, self.n, self.queue = ws, 0, []

    def send(self, method, params=None):
        self.n += 1
        self.ws.send(json.dumps({"id": self.n, "method": method, "params": params or {}}))
        return self.n

    def call(self, method, params=None, timeout=30):
        mid, end = self.send(method, params), time.time() + timeout
        while time.time() < end:
            raw = self.ws.recv(max(0.05, end - time.time()))
            msg = json.loads(raw) if raw else {}
            if msg.get("id") == mid:
                if msg.get("type") == "error":
                    raise RuntimeError(f"{method}: {msg.get('error')} {msg.get('message', '')}".strip())
                return msg.get("result") or {}
            if msg.get("type") == "event":
                self.queue.append(msg)
        raise TimeoutError(f"{method}: no answer from the browser")

    def next_event(self, timeout):
        if self.queue:
            return self.queue.pop(0)
        end = time.time() + timeout
        while True:
            raw = self.ws.recv(max(0.05, end - time.time()))
            if raw is None:
                return None
            msg = json.loads(raw)
            if msg.get("type") == "event":
                return msg

def jwt_info(token):
    """A JWT's header and claims, decoded but not verified ({} when it is not one)."""
    try:
        def part(s):
            return json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
        head, body = token.split(".")[:2]
        h, c = part(head), part(body)
        return {"header": h, "claims": c} if isinstance(h, dict) and isinstance(c, dict) else {}
    except (ValueError, TypeError):
        return {}

def jwt_who(info):
    c = info.get("claims", {})
    return str(next((c[k] for k in ("email", "preferred_username", "upn", "username", "unique_name", "name", "sub")
                     if c.get(k)), ""))[:80]

def jwt_summary(info):
    """One line about a JWT: who, roles, algorithm, expiry."""
    h, c = info.get("header", {}), info.get("claims", {})
    roles = c.get("roles") or c.get("role") or c.get("groups") or c.get("scope") or c.get("scp")
    if roles:
        roles = ",".join(map(str, roles)) if isinstance(roles, (list, tuple)) else str(roles)
    bits = [f"{jwt_who(info) or '?'}"] + ([f"roles {roles[:60]}"] if roles else []) + [f"alg {h.get('alg', '?')}"]
    exp = c.get("exp")
    if isinstance(exp, (int, float)) and not isinstance(exp, bool):
        exp = exp / 1000 if exp > 1e11 else exp                 # some issuers write milliseconds
        try:
            when = f"{datetime.fromtimestamp(exp):%Y-%m-%d %H:%M}"
        except (ValueError, OverflowError, OSError):
            when = str(c.get("exp"))
        left = exp - time.time()
        bits.append(f"expires {when}" + (" (expired)" if left < 0 else f" (in {int(left // 60)} min)" if left < 86400 else ""))
    else:
        bits.append("no expiry")
    return ", ".join(bits)

def jwt_leads(info):
    """What is worth a closer look in a JWT, as (lead text, severity)."""
    if not info:                                        # not a JWT: nothing to say about it
        return []
    h, c, out = info.get("header", {}), info.get("claims", {}), []
    alg = str(h.get("alg", "")).lower()
    if alg in ("none", ""):
        out.append(("JWT signed with alg 'none': check whether the server accepts unsigned tokens", "high"))
    elif alg.startswith("hs"):
        out.append((f"JWT signed with {h['alg']} (one shared secret): how strong is that secret?", "medium"))
    for k in ("jku", "x5u", "kid", "jwk"):
        if k in h:
            out.append((f"JWT header has '{k}': check how the server uses it to find the key", "medium"))
    if "exp" not in c:
        out.append(("JWT without an expiry (no exp claim)", "medium"))
    elif isinstance(c.get("exp"), (int, float)) and isinstance(c.get("iat"), (int, float)) \
            and c["exp"] - c["iat"] > 7 * 86400 * (1000 if c["exp"] > 1e11 else 1):
        days = (c["exp"] - c["iat"]) / (86400000 if c["exp"] > 1e11 else 86400)
        out.append((f"JWT valid for {int(days)} days", "low"))
    secret = [k for k in c if re.search(r"pass|secret|ssn|card", str(k), re.I)]
    if secret:
        out.append((f"JWT payload holds {', '.join(secret[:3])} (anyone holding the token can read it)", "medium"))
    return out

class BrowserRun:
    """One browser session: the decision on every request, and what it keeps (tokens,
    paths, screenshots). It answers through 'send' and does work that needs an answer
    (storage, screenshots) through 'call', so it runs the same against a test double."""
    def __init__(self, d, scope, allow=(), mode="strict", send=None, call=None, shots=30, log=None):
        self.d, self.scope, self.mode = d, scope, mode
        self.allow = [a.lower().lstrip("*.") for a in allow]
        self.send, self.call, self.max_shots = send, call, shots
        self.log = log or (lambda line: print(line, flush=True))
        self.tokens = {}                    # secret -> {kind, host, where, user, url, first}
        self.paths, self.requests = [], {}  # paths: (method, url, status)
        self.blocked, self.outside = {}, {}  # host -> (why, count)
        self.shots, self.seen_png, self.jobs, self.lines = [], set(), {}, []

    def note(self, line):
        self.lines.append(f"{datetime.now():%H:%M:%S}  {_ESC_SEQ.sub('', line)}")
        self.log(line)

    def verdict(self, url):
        """(go on, the verdict) for a request: in scope, your own machine or --allow'ed
        goes on; the rest only when the scope guard is warn or off."""
        u = urlsplit(url)
        if u.scheme not in ("http", "https", "ws", "wss"):
            return True, "internal"
        host = (u.hostname or "").lower()
        v = self.scope.verdict(host)
        if v in ("in", "self", "allow"):
            return True, v
        if any(host == a or host.endswith("." + a) for a in self.allow):
            return True, "allowed by you"
        return self.mode in ("warn", "off"), {"out": "out of scope", "conflict": "a scope conflict",
                                              "unknown": "not in the scope", "none": "no scope"}.get(v, v)

    def keep(self, url):
        """Tokens and paths are kept only from hosts in the scope (and your own machine)."""
        return self.scope.verdict((urlsplit(url).hostname or "").lower()) in ("in", "self")

    def token(self, secret, kind, where, url, user=""):
        secret = secret.strip()
        if len(secret) < 12 or secret in self.tokens:
            return
        host = (urlsplit(url).hostname or "").lower()
        info = jwt_info(secret) if kind == "jwt" else {}
        self.tokens[secret] = {"kind": kind, "host": host, "where": where, "url": url, "first": _now(),
                               "user": user or jwt_who(info), "info": info}
        # never the token itself: when an assistant runs the browser, this output is what it reads
        what = {"jwt": "JWT", "bearer": "bearer token", "cookie": "session cookie"}[kind]
        self.note(f"{G}{SYM['new']} {what}{N} " + (where[7:] if kind == "cookie" else f"in {where}")
                  + f" on {host}" + (f": {jwt_summary(info)}" if info else ""))

    def scan_text(self, text, where, url):
        for m in JWT_RE.finditer(text or ""):
            self.token(m.group(0), "jwt", where, url)

    def on_request(self, p):
        req = p.get("request", {})
        url, rid = req.get("url", ""), req.get("request")
        go, why = self.verdict(url)
        if p.get("isBlocked") and rid:
            self.send("network.continueRequest" if go else "network.failRequest", {"request": rid})
        host = (urlsplit(url).hostname or "").lower()
        if not go:
            first = host not in self.blocked
            self.blocked[host] = (why, self.blocked.get(host, ("", 0))[1] + 1)
            if first:
                self.note(f"{R}{SYM['err']} blocked{N} {host} ({why})  {DIM}--allow {host} if the login needs it{N}")
            return
        if why in ("out of scope", "a scope conflict", "not in the scope", "no scope"):
            if host not in self.outside:
                self.note(f"{Y}{SYM['warn']} outside the scope{N} {host} ({why}; the guard is {self.mode})")
            self.outside[host] = (why, self.outside.get(host, ("", 0))[1] + 1)
        if not self.keep(url):
            return
        self.requests[rid] = (req.get("method", "GET"), url)
        self.scan_text(url, "the URL", url)                 # /callback?access_token=eyJ...
        for m in _URL_SECRET.finditer(url):
            if m.group(1)[1:-1].lower() in ("access_token", "id_token", "token", "auth") and not JWT_RE.fullmatch(m.group(2)):
                self.token(m.group(2), "bearer", f"the URL parameter {m.group(1)[1:-1]}", url)
        for h in req.get("headers", []):
            name, value = h.get("name", "").lower(), (h.get("value") or {}).get("value", "")
            if name == "authorization" and value.lower().startswith("bearer "):
                tok = value[7:].strip()
                self.token(tok, "jwt" if JWT_RE.fullmatch(tok) else "bearer", "the Authorization header", url)
            elif name != "cookie":
                self.scan_text(value, f"the {h.get('name')} header", url)
        for c in req.get("cookies", []):
            value = (c.get("value") or {}).get("value", "")
            if JWT_RE.fullmatch(value):
                self.token(value, "jwt", f"cookie {c.get('name')}", url)
            elif AUTH_COOKIE.search(c.get("name", "")):
                self.token(f"{c.get('name')}={value}", "cookie", f"cookie {c.get('name')}", url)

    def on_response(self, p):
        req, resp = p.get("request", {}), p.get("response", {})
        method, url = self.requests.pop(req.get("request"), (None, None))
        if not url:
            return
        status = resp.get("status")
        if not _STATIC_URL.search(url):
            self.paths.append((method, url_clean(url), status))
            self.note(f"{DIM}{status or '?':>3} {method:<6} {url_clean(url)[:110]}{N}")
        for h in resp.get("headers", []):
            name, value = h.get("name", "").lower(), (h.get("value") or {}).get("value", "")
            if name == "set-cookie":
                cname, _, rest = value.partition("=")
                cval = rest.split(";", 1)[0]
                if JWT_RE.fullmatch(cval):
                    self.token(cval, "jwt", f"cookie {cname}", url)
                elif AUTH_COOKIE.search(cname) and cval:
                    self.token(f"{cname}={cval}", "cookie", f"cookie {cname}", url)
            else:
                self.scan_text(value, f"the {h.get('name')} response header", url)

    def on_settle(self, p):
        """A page loaded or changed route: once it has been quiet a moment, read its
        storage and take a screenshot."""
        if p.get("context") and self.keep(p.get("url", "")):
            self.jobs[p["context"]] = (time.time() + 1.2, p["url"])

    def on_event(self, msg):
        m, p = msg.get("method", ""), msg.get("params") or {}
        if m == "network.beforeRequestSent":
            self.on_request(p)
        elif m == "network.responseCompleted":
            self.on_response(p)
        elif m in ("browsingContext.load", "browsingContext.historyUpdated", "browsingContext.fragmentNavigated"):
            self.on_settle(p)

    def run_jobs(self, force=False):
        for ctx, (due, url) in list(self.jobs.items()):
            if force or time.time() >= due:
                del self.jobs[ctx]
                self.settled(ctx, url)

    def settled(self, ctx, url):
        try:
            res = self.call("script.evaluate", {
                "expression": "(() => { const o = {}; for (const [n, s] of [['localStorage', localStorage], "
                              "['sessionStorage', sessionStorage]]) for (let i = 0; i < s.length; i++) "
                              "o[n + ' ' + s.key(i)] = s.getItem(s.key(i)); return JSON.stringify(o); })()",
                "target": {"context": ctx}, "awaitPromise": False, "resultOwnership": "none"})
            stored = json.loads((res.get("result") or {}).get("value") or "{}")
            for key, value in stored.items():
                for m in JWT_RE.finditer(str(value)):
                    self.token(m.group(0), "jwt", key, url)
        except (RuntimeError, TimeoutError, ValueError):
            pass
        if len(self.shots) >= self.max_shots:
            return
        try:
            data = base64.b64decode(self.call("browsingContext.captureScreenshot", {"context": ctx}).get("data", ""))
        except (RuntimeError, TimeoutError, ValueError):
            return
        digest = hashlib.sha256(data).hexdigest()
        if data and digest not in self.seen_png:
            self.seen_png.add(digest)
            self.shots.append((url_clean(url), data))
            self.note(f"{M}{SYM['shot']}{N} screenshot {len(self.shots)}: {url_clean(url)[:100]}")

def browser_exe():
    return next((p for p in (shutil.which(b) for b in BROWSERS) if p), None)

def fill_tokens(d, st, words, default_host=""):
    """(words, {secret: placeholder}): a command line with {{jwt}}, {{bearer}} and
    {{cookie}} (or {{jwt:<host>}}) filled with the newest such credential for that host
    (the command's host, else the active box). A JWT is a bearer token too. Dies naming
    the gap when there is none. The record keeps the placeholders, and the caller puts
    them back into whatever the tool prints."""
    used = {}
    kinds = {"jwt": ("jwt",), "bearer": ("bearer", "jwt"), "cookie": ("cookie",)}
    def fill(m):
        kind, host = m.group(1), (m.group(2) or default_host or "").lower()
        h, keys = _host_keys(st, host)
        cands = [c for c in _norm_creds(st) if c.get("kind") in kinds[kind] and c.get("secret")
                 and (not host or (c.get("host") or "").lower() in keys)]
        if not cands:
            die(f"No {kind} for {host or 'this project'} yet: log in with 'pentrail browser <url>' first "
                "(or 'pentrail cred add' it).", 2)
        used[cands[-1]["secret"]] = m.group(0)
        return cands[-1]["secret"]
    return [TOKEN_PLACEHOLDER.sub(fill, w) for w in words], used

def cmd_browser(args):
    """Open a browser for in-scope recon and login: requests outside the scope are
    blocked, tokens, paths and screenshots are kept. See the comment above BROWSERS."""
    d = require_engagement()
    st = load_state(d)
    scope, by, why = Scope(d, st), actor(getattr(args, "by", None)), clean_why(getattr(args, "why", ""))
    if st.get("halted"):                 # the kill switch holds for the browser too, as for shot and capture
        log_event("panic", f"blocked while halted: browser {args.url or ''}".rstrip(), d, by)
        err("BLOCKED: pentrail is halted (panic). Nothing new touches a target until the tester clears it: "
            "pentrail panic --clear")
        sys.exit(3)
    url = args.url or (f"http://{st['target']}/" if st.get("target") else "")
    if not url:
        die("Usage: pentrail browser <url>   (no active box to start from)")
    if "://" not in url:
        url = "http://" + url
    if not scope.defined:
        die("No scope yet: the browser only goes where the scope allows. 'pentrail scope add <host>' first.")
    host = (urlsplit(url).hostname or "").lower()
    if by and (args.allow or args.proxy):
        log_event("scope", f"blocked: browser {url}  [--allow/--proxy as {by}]", d, by)
        err(f"BLOCKED: --allow and --proxy widen where the browser goes; that is yours to decide, and this runs "
            f"as {by}. Not opened.")
        sys.exit(3)
    allow = [a.lower().lstrip("*.") for a in args.allow or ()]
    v = scope.verdict(host)
    if v not in ("in", "self", "allow") and not any(host == a or host.endswith("." + a) for a in allow):
        log_event("scope", f"blocked: browser {url}  [{host} {v}]", d, by)
        err(f"BLOCKED: {host} is {'out of scope' if v == 'out' else 'not in the scope'}. Not opened.")
        sys.exit(3)
    rule = "web_content_discovery" if args.headless else "browser_login"
    if by and (pete_rules(d) or RULE_DEFAULTS).get(rule) == "deny":
        log_event("scope", f"blocked: browser {url}  [PeTe rule {rule}: deny]", d, by)
        err(f"BLOCKED: {rule} is 'deny' in the PeTe rules (0-scope/scope.md), and this runs as {by}. Not opened.")
        sys.exit(3)
    exe = browser_exe()
    if not exe:
        die("No Firefox found: sudo apt install firefox-esr   (pentrail drives it over WebDriver BiDi)")
    phase = st.get("phase", "enum")
    ev = evidence_dir(d, phase)
    start = datetime.now()
    base = f"{d.name}_{start:%Y-%m-%d_%H%M%S}_browser-{re.sub(r'[^A-Za-z0-9.-]', '-', host)[:40]}"
    profile = d / ".browser" / f"profile-{os.getpid()}"         # inside the project: a snap Firefox can read it
    profile.mkdir(parents=True, exist_ok=True)
    (profile / "user.js").write_text("".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n"
                                             for k, v in FIREFOX_PREFS.items()))
    errlog = open(profile / "browser.log", "w")
    _exit_on_sigterm()                   # panic: the 'finally' below closes Firefox instead of orphaning it
    proc = subprocess.Popen([exe, "--new-instance", "--profile", str(profile), "--remote-debugging-port", "0"]
                            + (["--headless"] if args.headless else []) + ["about:blank"],
                            stdin=subprocess.DEVNULL, stdout=errlog, stderr=errlog, start_new_session=True)
    mode = guard_mode()
    run = None
    try:
        ws_url, end = None, time.time() + 40
        while not ws_url and time.time() < end and proc.poll() is None:
            m = re.search(r"WebDriver BiDi listening on (ws://\S+)", _read(profile / "browser.log"))
            ws_url = m.group(1) if m else None
            time.sleep(0.2)
        if not ws_url:
            tail = "\n".join(_read(profile / "browser.log").strip().splitlines()[-6:])
            die("Firefox did not open its WebDriver BiDi port" + (f":\n{tail}" if tail else "."))
        try:
            bidi = Bidi(WebSocket(ws_url.rstrip("/") + "/session"))
            caps = {"acceptInsecureCerts": True}
            if args.proxy:
                caps["proxy"] = {"proxyType": "manual", "httpProxy": args.proxy, "sslProxy": args.proxy}
            bidi.call("session.new", {"capabilities": {"alwaysMatch": caps}})
            bidi.call("session.subscribe", {"events": ["network.beforeRequestSent", "network.responseCompleted",
                                                       "browsingContext.load", "browsingContext.historyUpdated",
                                                       "browsingContext.fragmentNavigated"]})
            bidi.call("network.addIntercept", {"phases": ["beforeRequestSent"]})
            ctx = bidi.call("browsingContext.getTree", {"maxDepth": 0})["contexts"][0]["context"]
        except (OSError, EOFError, RuntimeError, KeyError, IndexError, ValueError) as e:
            die(f"Could not drive Firefox over WebDriver BiDi: {e}. Nothing was recorded.")
        run = BrowserRun(d, scope, allow, mode, bidi.send, bidi.call, args.shots)
        _running_mark(d, {"cmd": f"browser {url}", "via": by, "since": _now(), "source": "browser", "label": host})
        bidi.send("browsingContext.navigate", {"context": ctx, "url": url, "wait": "none"})
        info(f"Browser on {url}  (scope guard {mode}" + (f", also allowed: {', '.join(args.allow)}" if args.allow else "")
             + ")")
        if not args.headless:
            print(f"    {DIM}Log in as you normally would. pentrail keeps the tokens, paths and screenshots of "
                  f"in-scope pages.{N}\n    {DIM}Close the window (or Ctrl-C here) when you are done.{N}")
        stop = time.time() + args.seconds if args.seconds else None
        while proc.poll() is None and (stop is None or time.time() < stop):
            msg = bidi.next_event(0.25)
            try:
                if msg:
                    run.on_event(msg)
                else:
                    run.run_jobs()
            except (EOFError, OSError, KeyboardInterrupt):
                raise
            except Exception as e:                       # one odd event: note it, keep the session
                run.note(f"{Y}{SYM['warn']}{N} skipped an event pentrail could not read ({type(e).__name__}: {e})")
        if proc.poll() is None:                          # --for ran out: look once more, then close
            run.run_jobs(force=True)
            try:
                bidi.call("browser.close", {}, timeout=5)
            except (RuntimeError, TimeoutError, EOFError, OSError):
                pass
    except (EOFError, OSError):
        pass                                             # the window was closed: keep what was seen
    except KeyboardInterrupt:
        if run:
            try:
                run.run_jobs(force=True)
            except (RuntimeError, TimeoutError, EOFError, OSError):
                pass
    finally:
        _running_mark(d, None)
        try:
            proc.terminate()
            proc.wait(timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            proc.kill()
        errlog.close()
        shutil.rmtree(profile, ignore_errors=True)       # its cookies and storage: kept below, or gone
        try:
            profile.parent.rmdir()                       # .browser/, when no other session uses it
        except OSError:
            pass
    if run is None:
        return
    browser_save(d, run, url, ev, base, start, by, why, args)

def browser_save(d, run, url, ev, base, start, by, why, args):
    """Record a browser session: the command, its log, screenshots, paths, tokens (as
    credentials, and as loot/tokens.env for your shell), leads from the JWTs."""
    shots = []
    for i, (page, data) in enumerate(run.shots, 1):
        slug = re.sub(r"[^A-Za-z0-9.-]+", "-", (urlsplit(page).path or "/").strip("/"))[:40] or "root"
        f = ev / f"{base}-{i:02d}-{slug}.png"
        f.write_bytes(data)
        shots.append(f)
    log = ev / f"{base}.txt"
    lines = [f"$ pentrail browser {url_clean(url)}", f"# {start:%Y-%m-%d %H:%M:%S} - {_now()}  scope guard {run.mode}"
             + (f", allowed: {', '.join(run.allow)}" if run.allow else "")]
    lines += [f"{s or '-':>3} {m:<6} {u}" for m, u, s in run.paths]
    lines += [f"blocked {h} ({w}, {n} request(s))" for h, (w, n) in sorted(run.blocked.items())]
    lines += [f"outside the scope {h} ({w}, {n} request(s))" for h, (w, n) in sorted(run.outside.items())]
    lines += [f"{t['kind']} from {t['where']} on {t['host']}: "
              + (jwt_summary(t["info"]) if t["info"] else t["user"] or "-") for t in run.tokens.values()]
    lines += [f"screenshot {rel(d, f)}" for f in shots]
    lines += ["", "# session"] + run.lines
    log.write_text(redact_text("\n".join(lines) + "\n")[0])
    phase = load_state(d).get("phase", "enum")
    with locked(d):
        st = load_state(d)
        scope = Scope(d, st)
        seg = {"cmd": f"browser {url}", "ts": start.timestamp(), "end": time.time(), "rc": 0, "via": by,
               "why": why, "marked": True}
        ctx = _cmd_context(f"browser {url}", scope)
        F = {"ports": [], "web": [(None, u, s, "") for _, u, s in run.paths], "names": [], "hosts": [],
             "vulns": [], "creds": [], "facts": {}}
        n = new_counts()
        apply_findings(d, st, F, ctx, scope, seg, phase, rel(d, log), n)
        cid = add_command(st, seg, phase, rel(d, log), ctx["hosts"], f"browser {url}")
        c = cmd_by_id(st, cid)
        if shots:
            c["shot"] = rel(d, shots[-1])
        for secret, t in run.tokens.items():
            if add_cred(st, cred_entry(t["user"], secret, t["host"], src=f"browser #{cid}", kind=t["kind"])):
                n["creds"] += 1
            for desc, sev in jwt_leads(t["info"]):
                if add_vector(d, st, f"{desc} ({t['host']}, #{cid})", t["host"], sig=f"jwt|{t['host']}|{desc}",
                              ptype="jwt", by=cid, sev=sev):
                    n["vectors"] += 1
        save_state(d, st)
        creds = [x for x in _norm_creds(st) if x.get("kind") in ("jwt", "bearer", "cookie")]
    if creds:                                            # for your shell: source loot/tokens.env
        loot = d / "loot"
        loot.mkdir(exist_ok=True)
        env = ["# tokens pentrail kept from 'pentrail browser' (newest last); source this file"]
        for x in creds:
            name = re.sub(r"[^A-Z0-9]+", "_", f"{x['kind']}_{x.get('host', '')}".upper()).strip("_")
            env.append(f"export {name}={shlex.quote(x['secret'])}")
        for kind in ("jwt", "bearer", "cookie"):
            last = [x for x in creds if x["kind"] == kind]
            if last:
                env.append(f"export {kind.upper()}={shlex.quote(last[-1]['secret'])}")
        f = loot / "tokens.env"
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)     # private from the first byte
        with os.fdopen(fd, "w") as fh:
            fh.write("\n".join(env) + "\n")
        f.chmod(0o600)
    log_event("browser", f"{url}: {len(run.paths)} path(s), {len(run.tokens)} token(s), {len(shots)} screenshot(s), "
              f"{sum(x[1] for x in run.blocked.values())} request(s) blocked -> {rel(d, log)}"
              + (f"  why: {why}" if why else ""), d, by)
    print()
    ok(f"Browser session #{cid}: {rel(d, log)}")
    report_counts(n)
    if run.blocked:
        print(f"    {DIM}blocked: {', '.join(sorted(run.blocked))}  (--allow <host> if the login needed one){N}")
    if run.tokens:
        print(f"    {DIM}use them without showing them: pentrail shot -- curl -H 'Authorization: Bearer {{{{jwt}}}}' "
              f"{url}   ;   in your shell: source loot/tokens.env{N}")

# --- export: Markdown -> styled HTML (print it, or let a converter make the PDF) -------
REPORT_CSS = """
@page { size: A4; margin: 18mm 16mm; }
:root { --ink:#1f2328; --muted:#59636e; --line:#d1d9e0; --accent:#cf222e; --bg:#ffffff; --soft:#f6f8fa; }
* { box-sizing: border-box; }
body { font: 10.5pt/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans", Helvetica, Arial, sans-serif;
       color: var(--ink); background: var(--bg); max-width: 900px; margin: 0 auto; padding: 32px 24px; }
h1, h2, h3, h4 { font-weight: 600; line-height: 1.25; page-break-after: avoid; }
h1 { font-size: 22pt; letter-spacing: -0.01em; margin: 0 0 16px; padding-bottom: 8px; border-bottom: 1px solid var(--line); }
body > h1:first-of-type { border-bottom: 3px solid var(--accent); }
h2 { font-size: 15pt; margin-top: 34px; padding-bottom: 5px; border-bottom: 1px solid var(--line); }
h3 { font-size: 12.5pt; margin-top: 24px; }
h4 { font-size: 11pt; margin-top: 18px; color: var(--muted); }
a { color: var(--accent); text-decoration: none; }
table { border-collapse: collapse; width: 100%; margin: 10px 0 16px; font-size: 9.5pt; }
th, td { border: 1px solid var(--line); padding: 6px 10px; text-align: left; vertical-align: top; }
th { background: var(--soft); font-weight: 600; }
code { font: 9pt/1.4 ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", "DejaVu Sans Mono", monospace;
       background: rgba(129,139,152,.12); padding: .15em .4em; border-radius: 6px; word-break: break-all; }
pre { background: var(--soft); color: var(--ink); border: 1px solid var(--line); padding: 12px 14px; border-radius: 6px;
      overflow-x: auto; white-space: pre-wrap; page-break-inside: avoid; }
pre code { background: none; color: inherit; padding: 0; }
img { max-width: 100%; border: 1px solid var(--line); border-radius: 6px; }
sub { color: var(--muted); }
.sev { display: inline-block; padding: 0 7px; border-radius: 2em; border: 1px solid rgba(31,35,40,.12);
       font-weight: 500; font-size: 9pt; line-height: 1.6; }
.sev-critical { background:#d1242f; color:#fff; border-color:#d1242f; } .sev-high { background:#fff1e5; color:#bc4c00; }
.sev-medium { background:#fff8c5; color:#9a6700; } .sev-low { background:#f6f8fa; color:#424a53; }
.sev-info { background:#f6f8fa; color:#59636e; }
figure.fig { margin: 14px 0 22px; page-break-inside: avoid; }
figure.fig svg, figure.fig img { display: block; max-width: 100%; height: auto; border: 0; }
figure.fig figcaption { color: var(--muted); font-size: 9pt; margin-top: 6px; }
@media print { body { padding: 0; max-width: none; } h2 { page-break-before: auto; } a { color: inherit; } }
"""

def _inline(s):
    import html as _h
    s = _h.escape(s, quote=False)
    s = re.sub(r"`([^`]+)`", lambda m: f"<code>{m.group(1)}</code>", s)
    s = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)", r'<img alt="\1" src="\2">', s)
    s = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", r'<a href="\2">\1</a>', s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<![\w*])_([^_]+)_(?![\w])", r"<em>\1</em>", s)
    s = re.sub(r"&lt;(/?sub)&gt;", r"<\1>", s)
    s = re.sub(r"\b(Critical|High|Medium|Low|Info)\b(?=</td>)",
               lambda m: f'<span class="sev sev-{m.group(1).lower()}">{m.group(1)}</span>', s)
    return s

def md_to_html(md):
    """A small Markdown renderer for pentrail's own docs: headings, paragraphs,
    lists, task lists, tables, fenced code, images, links, bold/italic/code."""
    import html as _h
    md = re.sub(r"<!--.*?-->", "", md, flags=re.S)
    lines, out, i = md.split("\n"), [], 0
    para = []
    def flush():
        if para:
            out.append("<p>" + _inline(" ".join(para)) + "</p>")
            para.clear()
    while i < len(lines):
        line = lines[i]
        s = line.strip()
        if s.startswith("```"):
            flush()
            code = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code.append(lines[i]); i += 1
            out.append("<pre><code>" + _h.escape("\n".join(code)) + "</code></pre>")
            i += 1; continue
        m = re.match(r"^(#{1,6})\s+(.*)$", s)
        if m:
            flush()
            lvl = len(m.group(1))
            hid = gh_slug(m.group(2))
            out.append(f'<h{lvl} id="{hid}">{_inline(m.group(2))}</h{lvl}>')
            i += 1; continue
        if s.startswith("|") and i + 1 < len(lines) and re.match(r"^\|?\s*:?-{2,}", lines[i + 1].strip()):
            flush()
            def cells(row):
                row = row.strip().strip("|")
                return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", row)]
            head = cells(s)
            rows = []
            i += 2
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append(cells(lines[i])); i += 1
            t = ["<table><thead><tr>" + "".join(f"<th>{_inline(c)}</th>" for c in head) + "</tr></thead><tbody>"]
            t += ["<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in r) + "</tr>" for r in rows]
            out.append("".join(t) + "</tbody></table>")
            continue
        m = re.match(r"^(\s*)([-*+]|\d+[.)])\s+(.*)$", line)
        if m:
            flush()
            tag = "ol" if m.group(2)[0].isdigit() else "ul"
            items = []
            while i < len(lines):
                mm = re.match(r"^(\s*)([-*+]|\d+[.)])\s+(.*)$", lines[i])
                if not mm:
                    if lines[i].startswith("   ") and items:        # continuation / nested block
                        items[-1] += "\n" + lines[i].strip(); i += 1; continue
                    break
                items.append(mm.group(3)); i += 1
            lis = []
            for it in items:
                first, _, more = it.partition("\n")
                box = re.match(r"^\[([ xX])\]\s+(.*)$", first)
                body = (("&#9745; " if box.group(1).lower() == "x" else "&#9744; ") + _inline(box.group(2))) \
                    if box else _inline(first)
                if more.strip():
                    body += md_to_html(more)
                lis.append(f"<li>{body}</li>")
            out.append(f"<{tag}>" + "".join(lis) + f"</{tag}>")
            continue
        if not s:
            flush(); i += 1; continue
        para.append(s); i += 1
    flush()
    return "\n".join(out)

def export_html(d, md_file, st, mask=False):
    """report.md -> report.html next to it, styled for screen and print. Masked, the
    screenshots it carries are drawn again from their text with the secrets hidden."""
    import html as _h
    body = inline_figures(md_to_html(_read(md_file)), md_file.parent, _secrets(st) if mask else ())
    title = f"Penetration test report - {d.name}"
    page = (f"<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n"
            f"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
            f"<title>{_h.escape(title)}</title>\n<style>{REPORT_CSS}</style></head>\n"
            f"<body>\n{body}\n</body></html>\n")
    out = md_file.with_suffix(".html")
    out.write_text(page)
    return out

def export_pdf(d, html_file):
    """Use whatever converter is installed; None if there is none."""
    pdf = html_file.with_suffix(".pdf")
    for exe in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        if shutil.which(exe):
            cmd = [exe, "--headless", "--disable-gpu", "--no-sandbox", f"--print-to-pdf={pdf}",
                   "--no-pdf-header-footer", html_file.as_uri()]
            break
    else:
        if shutil.which("wkhtmltopdf"):
            cmd = ["wkhtmltopdf", "--enable-local-file-access", str(html_file), str(pdf)]
        elif shutil.which("pandoc"):
            cmd = ["pandoc", str(html_file.with_suffix(".md")), "-o", str(pdf)]
        else:
            return None
    try:
        subprocess.run(cmd, capture_output=True, timeout=120, cwd=str(html_file.parent))
    except (OSError, subprocess.TimeoutExpired):
        return None
    return pdf if pdf.exists() else None
PLAYBOOK = {
    "ftp":    ["ftp {t}  # try anonymous:anonymous", "nmap -p{p} --script ftp-anon,ftp-syst {t}"],
    "ssh":    ["nmap -p{p} --script ssh2-enum-algos,ssh-auth-methods {t}", "ssh-audit {t}"],
    "smtp":   ["nmap -p{p} --script smtp-commands,smtp-enum-users {t}",
               "smtp-user-enum -M VRFY -U users.txt -t {t}"],
    "domain": ["dig axfr @{t} <domain>   # zone transfer", "dnsenum --dnsserver {t} <domain>"],
    # http/https are generated by web_steps() from config (web_tool + wordlist)
    "netbios-ssn": ["enum4linux-ng -A {t}", "smbclient -L //{t}/ -N   # null session",
                    "nmap -p139,445 --script smb-enum-shares,smb-os-discovery {t}"],
    "microsoft-ds": ["enum4linux-ng -A {t}", "smbclient -L //{t}/ -N   # null session",
                     "nmap -p445 --script smb-enum-shares,smb-vuln-* {t}"],
    "snmp":   ["snmpwalk -v2c -c public {t}", "onesixtyone {t} public"],
    "ldap":   ["nmap -p{p} --script ldap-rootdse {t}",
               "ldapsearch -x -H ldap://{t} -s base namingcontexts"],
    "mysql":  ["nmap -p{p} --script mysql-info,mysql-empty-password {t}", "mysql -h {t} -u root"],
    "ms-sql-s": ["nmap -p{p} --script ms-sql-info,ms-sql-empty-password {t}"],
    "rdp":    ["nmap -p{p} --script rdp-ntlm-info {t}  # hostname/domain"],
    "pop3":   ["nmap -p{p} --script pop3-capabilities {t}"],
    "imap":   ["nmap -p{p} --script imap-capabilities {t}"],
    "wsman":  ["nmap -p{p} --script http-title {t}  # WinRM; evil-winrm once you have creds"],
    "nfs":    ["showmount -e {t}", "nmap -p{p} --script nfs-ls,nfs-showmount {t}"],
    "redis":  ["redis-cli -h {t} info", "nmap -p{p} --script redis-info {t}"],
    "mongodb":["nmap -p{p} --script mongodb-info {t}"],
    "postgresql": ["nmap -p{p} --script pgsql-brute {t}"],
    "rpcbind":["rpcinfo -p {t}"],
}
PORT_FALLBACK = {80: "http", 8080: "http", 8000: "http", 8443: "https", 443: "https",
                 445: "microsoft-ds", 139: "netbios-ssn", 5985: "wsman", 5986: "wsman"}

def web_steps(scheme, port, t):
    """Directory brute-force step built from config (web_tool + wordlist)."""
    tool = CFG.get("web_tool", "feroxbuster")
    wl = CFG.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
    url = f"{scheme}://{t}:{port}"
    k = " -k" if scheme == "https" else ""
    if tool == "ffuf":
        brute = f"ffuf -u {url}/FUZZ -w {wl}{k}"
    elif tool == "gobuster":
        brute = f"gobuster dir -u {url} -w {wl}{k}"
    else:
        brute = f"feroxbuster -u {url} -w {wl}{k}"
    steps = [f"whatweb {url}  &&  curl -s{'k' if scheme == 'https' else ''}I {url}", brute]
    if scheme == "https":
        steps.append(f"nmap -p{port} --script ssl-cert,ssl-enum-ciphers {t}  # hostnames in the cert")
    steps.append(f"nikto -h {url}")
    steps.append("check /robots.txt, page source, and vhosts via the Host header")
    return steps

DIRBUSTERS = ("feroxbuster", "ffuf", "gobuster", "dirsearch", "dirb", "wfuzz")
# Tools that count as one when pentrail asks "was this already run?"
TOOL_GROUPS = (frozenset(DIRBUSTERS), frozenset(("netexec", "nxc", "crackmapexec", "cme")),
               frozenset(("enum4linux", "enum4linux-ng")))

def _tool_group(name):
    n = (name or "").lower()
    return next((g for g in TOOL_GROUPS if n in g), frozenset((n,)))

def _latest_scan(d):
    files = [f for sd in scan_dirs(d) for f in sd.iterdir() if f.is_file()]
    return max(files, key=lambda p: p.stat().st_mtime, default=None)

def _web_scheme(p):
    """'http' or 'https' for a port that serves the web, else None."""
    port, svc = p["port"], p["service"] or "unknown"
    key = svc if (svc in PLAYBOOK or svc in ("http", "https")) else PORT_FALLBACK.get(port, svc)
    if key in ("http", "https", "ssl/http", "http-proxy"):
        return "https" if ("https" in key or "ssl" in svc or port in (443, 8443)) else "http"
    return None

# Your own steps ('pentrail step add'): checks you add to a project, next to the
# playbook's. They are part of the record, so 'next --steps', PeTe's plan (next --json)
# and 'pentrail round' all take them up, for every host with that port or service open.
STEP_ALIASES = {"smb": ("microsoft-ds", "netbios-ssn"), "http": ("http", "https"), "https": ("https",),
                "winrm": ("wsman",)}
STEP_USAGE = ('Usage: pentrail step  |  step add <port|service|web> "<command with {t}, {url} or {name}>" '
              '[--why "<what for>"]  |  step rm <S-id>')

def _own_step_on(on, p):
    """Does an own step for 'on' (a port, a service, 'web', 'smb') go with port entry p?"""
    on = str(on).lower()
    if on.isdigit():
        return p["port"] == int(on)
    if on == "web":
        return bool(_web_scheme(p))
    names = STEP_ALIASES.get(on, (on,))
    return (p["service"] or "").lower() in names or PORT_FALLBACK.get(p["port"]) in names

def own_step_text(s, h, p):
    """An own step with the host filled in: {t} the IP, {name} the hostname (or the IP),
    {p} the port, {url} scheme://IP:port. {{jwt}} and the like stay for 'shot' to fill."""
    url = f"{_web_scheme(p) or 'http'}://{h['ip']}:{p['port']}"
    return (s["cmd"].replace("{url}", url).replace("{name}", h.get("name") or h["ip"])
            .replace("{p}", str(p["port"])).replace("{t}", h["ip"]))

def _own_steps_for(st, h):
    """The own steps of a project, filled in for one host: {text: step}."""
    own = (st or {}).get("steps") or []
    return {own_step_text(s, h, p): s for p in h["ports"] for s in own if _own_step_on(s["on"], p)}

def _host_steps(h, st=None):
    """[(port, service, [step, ...])] for a host's open ports: the playbook's steps, then
    your own for that port or service (with st)."""
    out, own = [], (st or {}).get("steps") or []
    for p in sorted(h["ports"], key=lambda p: p["port"]):
        port, svc = p["port"], p["service"] or "unknown"
        scheme = _web_scheme(p)
        if scheme:
            steps = web_steps(scheme, port, h["ip"])
        else:
            key = svc if svc in PLAYBOOK else PORT_FALLBACK.get(port, svc)
            steps = [s.format(t=h["ip"], p=port, h=h["ip"]) for s in PLAYBOOK.get(key, [])]
        steps += [own_step_text(s, h, p) for s in own if _own_step_on(s["on"], p)]
        out.append((port, svc, steps))
    return out

# --- which recorded commands ran against a host --------------------------------------
_RANGE_HINT = re.compile(r"\d/\d|\d-\d")

@functools.lru_cache(maxsize=1024)
def _word_re(k):
    """A host as a whole word: 10.10.10.5 is not found inside 10.10.10.50."""
    return re.compile(r"(?<![\w.-])%s(?![\w-]|\.\w)" % re.escape(k), re.I)

def _host_keys(st, host):
    """(the tracked host or None, the lowercase addresses and names it goes by)."""
    h = _find_host(st, host)
    if not h:
        return None, {host.lower()}
    return h, {k.lower() for k in (h["ip"], *h.get("aliases", []))}

def _targets_host(targets, keys, ip):
    """Does a command line's target list (from hosts_in_command) take in the host?"""
    ipo = _ip_obj(ip) if ip else None
    def has(t):
        if t["host"].lower() in keys:
            return True
        if ipo is None:
            return False
        if t["net"] is not None:
            return t["net"].version == ipo.version and ipo in t["net"]
        return bool(t["range"]) and ipo.version == 4 and t["range"][0] <= int(ipo) <= t["range"][1]
    if any(has(t) for t in targets if t["excluded"]):
        return False
    return any(has(t) for t in targets if not t["excluded"] and not t["header"])

def _cmd_on_host(c, keys, ip=None):
    """Did a recorded (or running) command run against this host: among its targets,
    named in its command line as a whole word, or inside a network or range it
    scanned and did not leave out with --exclude."""
    cmd = c.get("cmd") or ""
    if "exclude" in cmd or " -eh" in cmd:              # rare: decide from the command line
        return _targets_host(hosts_in_command(cmd), keys, ip)
    if any(x.lower() in keys for x in c.get("hosts", ())):
        return True
    low = cmd.lower()                                   # the word check only where the text is there
    if any(k.lower() in low and _word_re(k).search(cmd) for k in keys):
        return True
    return bool(ip) and bool(_RANGE_HINT.search(cmd)) and _targets_host(hosts_in_command(cmd), keys, ip)

_RUN = re.compile(r"[\w.-]+")
_HOST_INDEX = [None, 0, None, None]         # the commands list, its length, the hosts' keys, the index

def _run_keys(run):
    """The host keys a run of [\\w.-] characters can hold for _word_re() at its start: the
    whole run, or the run cut where a dot is not followed by a word character."""
    yield run
    for i, ch in enumerate(run):
        if ch == "." and (i + 1 == len(run) or run[i + 1] in ".-"):
            yield run[:i]

def _host_cmd_index(st):
    """{host ip: the commands that ran against it} for every tracked host, in one pass over
    the commands; the same answer as _cmd_on_host() per host, without trying every host
    against every command. Kept while the commands and hosts are the same."""
    cs = st["commands"]
    hosts = [(h["ip"], frozenset(k.lower() for k in (h["ip"], *h.get("aliases", [])))) for h in st["hosts"]]
    if _HOST_INDEX[0] is cs and _HOST_INDEX[1] == len(cs) and _HOST_INDEX[2] == hosts:
        return _HOST_INDEX[3]
    owner, odd = {}, []                         # key -> hosts; keys a run cannot hold (IPv6)
    for ip, keys in hosts:
        for k in keys:
            owner.setdefault(k, []).append(ip)
            if not re.fullmatch(r"\w[\w.-]*", k) and k not in odd:
                odd.append(k)
    out = {ip: [] for ip, _ in hosts}
    for c in cs:
        cmd = c.get("cmd") or ""
        if "exclude" in cmd or " -eh" in cmd:      # rare: decide from the command line
            targets = hosts_in_command(cmd)
            hit = {ip for ip, keys in hosts if _targets_host(targets, keys, ip)}
        else:
            hit = {ip for x in c.get("hosts", ()) for ip in owner.get(x.lower(), ())}
            for m in _RUN.finditer(cmd):
                for k in _run_keys(m.group(0).lower()):
                    if k in owner and _word_re(k).search(cmd):
                        hit.update(owner[k])
            low = cmd.lower()
            for k in odd:
                if k in low and _word_re(k).search(cmd):
                    hit.update(owner[k])
            if len(hit) < len(out) and _RANGE_HINT.search(cmd):
                targets = hosts_in_command(cmd)
                hit.update(ip for ip, keys in hosts if ip not in hit and _targets_host(targets, keys, ip))
        for ip in hit:
            out[ip].append(c)
    _HOST_INDEX[:] = [cs, len(cs), hosts, out]
    return out

def _host_cmds(st, host):
    """The recorded commands that ran against a host."""
    h, keys = _host_keys(st, host)
    if not h:
        return [c for c in st["commands"] if _cmd_on_host(c, keys, host)]
    return list(_host_cmd_index(st).get(h["ip"], ()))

def _step_hits(st, host, step, cmds=None):
    """The recorded commands that did a 'next' step on a host: the same tool (the
    dirbusters count as one), and for nmap the same NSE script."""
    tool = re.split(r"[ /]", step.strip())[0].lower()
    if tool.startswith("check"):
        return []
    script = re.search(r"--script\s+([\w-]+)", step) if tool == "nmap" else None
    group = _tool_group(tool)
    out = []
    for c in _host_cmds(st, host) if cmds is None else cmds:
        if tool == "nmap":
            if script and script.group(1) in c["cmd"]:
                out.append(c)
        elif c.get("prog") in group:
            out.append(c)
    return out

def _step_done(st, host, step, legacy="", cmds=None):
    tool = re.split(r"[ /]", step.strip())[0].lower()
    if _step_hits(st, host, step, cmds):
        return True
    # projects from before 1.2: tool named in the logbook
    return bool(legacy) and not tool.startswith("check") and tool in legacy

def enum_steps(st, h, legacy=""):
    items, cmds = [], _host_cmds(st, h["ip"])
    for port, svc, steps in _host_steps(h, st):
        for s in steps:
            items.append((f"{port}/{svc}: {s}", _step_done(st, h["ip"], s, legacy, cmds)))
    return items

# --- coverage checks, next to the per-port playbook ----------------------------------
# The scans that find what the per-port steps cannot see: ports outside nmap's top
# 1000, versions of ports a fast scan found, UDP services, virtual hosts.
COVERAGE = {"full-tcp": "Full TCP port scan",
            "versions": "Service versions (-sV) on every open TCP port",
            "udp": "UDP top ports",
            "vhosts": "Virtual hosts on the web server"}

def _scan_types(words):
    """nmap scan type letters: -sS -sU -sCV -> {'S', 'U', 'C', 'V'}."""
    return {ch for w in words if re.fullmatch(r"-s[A-Za-z]+", w) for ch in w[2:]}

def _port_list(words):
    """The -p of an nmap/masscan/naabu command line: None (default ports), 'all', or a
    set of TCP ports."""
    spec = None
    for i, w in enumerate(words):
        if w in ("-p", "--ports") and i + 1 < len(words):
            spec = words[i + 1]
        elif w.startswith("--ports="):
            spec = w[8:]
        elif w.startswith("-p") and not w.startswith("--"):
            spec = w[2:]
    if spec is None:
        return None
    ports = set()
    for item in spec.split(","):
        if item[:2] in ("U:", "S:"):                   # UDP / SCTP ports
            continue
        item = item[2:] if item.startswith("T:") else item
        lo, dash, hi = item.partition("-")
        try:
            if dash:
                a, b = int(lo or 1), int(hi or 65535)
                if a <= 1 and b >= 65535:
                    return "all"
                ports.update(range(a, b + 1))
            else:
                ports.add(int(item))
        except ValueError:
            continue
    return ports

def _is_full_tcp(c):
    words, prog = _words(c.get("cmd") or ""), c.get("prog")
    if prog == "rustscan":                             # all ports unless told otherwise
        line = " " + " ".join(words)
        return not re.search(r"\s(?:-p|--ports|--top|-r|--range)\b", line) or \
            bool(re.search(r"\s(?:-r|--range)[ =]?[01]-65535\b", line))
    if prog not in ("nmap", "masscan", "naabu"):
        return False
    types = _scan_types(words)
    if "U" in types and not types & set("STAWMNFX"):   # a UDP-only scan
        return False
    return _port_list(words) == "all"

def _is_sv(c):
    words = _words(c.get("cmd") or "")
    return c.get("prog") == "nmap" and ("-A" in words or "V" in _scan_types(words))

def _is_udp(c):
    prog = c.get("prog")
    if prog == "nmap":
        return "U" in _scan_types(_words(c.get("cmd") or ""))
    return (prog == "masscan" and "U:" in (c.get("cmd") or "")) or prog == "udp-proto-scanner"

def _is_vhost_fuzz(c):
    cmd, prog = c.get("cmd") or "", c.get("prog")
    if prog == "gobuster":
        return "vhost" in _words(cmd)
    return prog in ("ffuf", "wfuzz") and bool(re.search(r"Host:\s*\S*FUZZ", cmd, re.I))

COVERAGE_TEST = {"full-tcp": _is_full_tcp, "versions": _is_sv, "udp": _is_udp, "vhosts": _is_vhost_fuzz}

def _covers_port(c, port):
    pl = _port_list(_words(c.get("cmd") or ""))
    return pl == "all" or (isinstance(pl, set) and port in pl)

def _dns_wordlist():
    """A subdomain list for vhost fuzzing, from the SecLists your 'wordlist' is in."""
    m = re.match(r"(.*?/seclists)/", CFG.get("wordlist", ""), re.I)
    return (m.group(1) if m else "/usr/share/seclists") + "/Discovery/DNS/subdomains-top1million-5000.txt"

def _vhost_domain(st, h):
    """The domain to fuzz virtual hosts under: the project's domain when the host has a
    name in it, else the host's shortest name ('' while it has none)."""
    names = sorted({*h.get("aliases", []), *(n["name"] for n in st["names"] if n.get("ip") == h["ip"])},
                   key=len)
    if _ip_obj(h["ip"]) is None:
        names.insert(0, h["ip"])
    dom = str((st.get("facts") or {}).get("domain", "")).lower()
    if dom and any(n == dom or n.endswith("." + dom) for n in names):
        return dom
    return names[0] if names else ""

def coverage(st, h, cmds=None):
    """[(id, title, step, done, [command ids])]: the coverage checks for one host."""
    ip = h["ip"]
    cmds = _host_cmds(st, ip) if cmds is None else cmds
    def ids(cs):
        return [c["id"] for c in cs]
    hits = [c for c in cmds if _is_full_tcp(c)]
    out = [("full-tcp", COVERAGE["full-tcp"], f"nmap -p- --min-rate 2000 -oN 1-enum/scans/allports_{ip}.txt {ip}",
            bool(hits), ids(hits))]
    tcp = sorted(p["port"] for p in h["ports"] if p["proto"] == "tcp")
    if tcp:
        by_id = {c["id"]: c for c in st["commands"]}
        sv = [c for c in cmds if _is_sv(c)]
        def covered(p):
            first = by_id.get(p.get("by"))       # the scan that found it ran -sV
            return bool(p.get("version")) or bool(first and _is_sv(first)) or \
                any(_covers_port(c, p["port"]) for c in sv)
        todo = sorted(p["port"] for p in h["ports"] if p["proto"] == "tcp" and not covered(p))
        out.append(("versions", COVERAGE["versions"],
                    f"nmap -sC -sV -p{','.join(map(str, todo or tcp))} -oN 1-enum/scans/services_{ip}.txt {ip}",
                    not todo, ids(sv)))
    else:
        out.append(("versions", "Initial scan: top ports with versions and default scripts",
                    f"nmap -sC -sV -oN 1-enum/scans/initial_{ip}.txt {ip}", False, []))
    hits = [c for c in cmds if _is_udp(c)]
    out.append(("udp", COVERAGE["udp"], f"sudo nmap -sU --top-ports 100 -oN 1-enum/scans/udp_{ip}.txt {ip}",
                bool(hits), ids(hits)))
    web = [(p["port"], _web_scheme(p)) for p in sorted(h["ports"], key=lambda p: p["port"]) if _web_scheme(p)]
    if web:
        port, scheme = next((w for w in web if w[0] in (80, 443)), web[0])
        dom = _vhost_domain(st, h)
        hits = [c for c in cmds if _is_vhost_fuzz(c)]
        out.append(("vhosts", COVERAGE["vhosts"],
                    f"ffuf -u {scheme}://{ip}:{port}/ -H 'Host: FUZZ.{dom or '<domain>'}' -w {_dns_wordlist()} -ac"
                    + ("" if dom else "   # find the domain first: redirects, certificates"),
                    bool(hits), ids(hits)))
    return out

def _next_up(d, st, h=None):
    """The one step to suggest first for the active box (or h): the full port scan if it
    is missing, else the first per-port step to do, else the next coverage check."""
    h = h or _find_host(st, st.get("target") or "")
    if not h:
        return None
    cmds, legacy = _host_cmds(st, h["ip"]), _legacy_log(d)
    cov = coverage(st, h, cmds)
    todo_cov = [step for _, _, step, done, _ in cov if not done]
    if not h["ports"] or (cov and not cov[0][3]):        # no ports yet, or no full TCP scan yet
        return todo_cov[0] if todo_cov else None
    for _, _, steps in _host_steps(h, st):
        for s in steps:
            if not s.startswith("check") and not _step_done(st, h["ip"], s, legacy, cmds):
                return s
    return todo_cov[0] if todo_cov else None

def _legacy_log(d):
    """Projects from before 1.2: steps named in the old logbook or notes count as done."""
    return (_read(d / "logbook.md") + _read(d / "notes" / "notes.md")).lower() \
        if (d / "notes" / "notes.md").exists() else ""

def next_plan(d, st, h):
    """'next' for scripts and AI assistants: the coverage checks and the per-port
    playbook for one host, each step done (with the commands that did it) or still
    to do, plus what runs on it right now. No credentials."""
    legacy, cmds = _legacy_log(d), _host_cmds(st, h["ip"])
    steps, untouched, manual = [], [], []
    for cid, title, step, done, ids in coverage(st, h, cmds):
        steps.append({"source": "coverage", "id": cid, "title": title, "step": step, "done": done, "by": ids})
    mine = _own_steps_for(st, h)
    for port, svc, ss in _host_steps(h, st):
        if not ss:
            manual.append(f"{port}/{svc}")
            continue
        todo = 0
        for s in ss:
            hits = _step_hits(st, h["ip"], s, cmds)
            done = bool(hits) or _step_done(st, h["ip"], s, legacy, cmds)
            todo += not done
            steps.append({"source": "own" if s in mine else "playbook", "port": port, "service": svc,
                          "step": s, "done": done, "by": [c["id"] for c in hits]})
            if s in mine:                                   # yours: its id and what it is for
                steps[-1].update(own=f"S{mine[s]['id']}", why=mine[s].get("why", ""))
        if todo == len(ss):
            untouched.append(f"{port}/{svc}")
    keys = _host_keys(st, h["ip"])[1]
    return {"project": d.name, "host": h["ip"], "name": h.get("name", ""), "os": h.get("os", ""),
            "active_box": h["ip"] == st.get("target"),
            "ports": [{"port": p["port"], "proto": p["proto"], "service": p["service"],
                       "version": p.get("version", "")}
                      for p in sorted(h["ports"], key=lambda p: (p["proto"], p["port"]))],
            "steps": steps,
            "todo": sum(1 for s in steps if not s["done"]), "done": sum(1 for s in steps if s["done"]),
            "untouched": untouched, "manual": manual,
            "running": [_running_json(st, r) for r in running_now(d) if _cmd_on_host(r, keys, h["ip"])],
            "other_hosts": [x["ip"] for x in st["hosts"] if x is not h and x["ports"]
                            and any(not dn for _, dn in enum_steps(st, x, legacy))]}

@with_lock
def cmd_next(args):
    d = require_engagement()
    st = load_state(d)
    as_json = getattr(args, "json", False)
    n = auto_ingest_scans(d, st, quiet=as_json)
    asked = getattr(args, "host", None)
    target = asked or st.get("target") or current_target()
    h = _find_host(st, target) if target else None
    if asked and not h:
        die(f"Unknown host {asked} (see 'pentrail hosts')")
    if as_json:
        if not h and target:
            h = host_entry(target)          # known only as the target: the scans to start with
        print(json.dumps(next_plan(d, st, h) if h else
                         {"project": d.name, "host": None, "steps": [],
                          "hint": "no active box: pentrail target <host>"}, indent=2))
        return
    if not h or not h["ports"]:
        scan = _latest_scan(d)
        info(f"No open ports known for {target or 'the target'} yet: scan it in 'pentrail capture'"
             " or through 'pentrail shot', or put a scan file in 1-enum/scans/.")
        if scan:
            print(f"    {DIM}(read {rel(d, scan)}, no open ports for this host in it){N}")
        return
    keys = _host_keys(st, h["ip"])[1]
    running = [r for r in running_now(d) if _cmd_on_host(r, keys, h["ip"])]
    if getattr(args, "steps", False) or getattr(args, "cmd", "") == "suggest":
        _next_steps(d, st, h, n, running)
    else:
        _next_record(d, st, h, n, keys, running)
    others = [x["ip"] for x in st["hosts"] if x is not h and x["ports"]]
    if others:
        print(f"{DIM}Other hosts: {', '.join(others)}  (pentrail next <host>){N}")
    tl = d / "logbook.md"
    if tl.exists():
        mins = (time.time() - tl.stat().st_mtime) / 60
        if mins > int(CFG["stale_minutes"]):
            print(f"{DIM}Nothing logged for {int(mins)} min: note what you tried (pentrail note ...) "
                  f"so you don't try it twice.{N}")
    save_state(d, st)

_SCANNERS = frozenset(("nmap", "masscan", "naabu", "rustscan"))
_URL_PORT = re.compile(r"\b(https?)://(?:[^\s/@'\"]*@)?(\[[0-9a-fA-F:.]+\]|[^\s/:'\"<>|;,()?#]+)(?::(\d+))?", re.I)
COVERAGE_SHORT = {"full-tcp": "all TCP ports (-p-)", "versions": "versions (-sV)", "udp": "UDP",
                  "vhosts": "virtual hosts"}

def _cmd_ports(c, keys, playbook_ids):
    """The ports a recorded command aimed at on one host: its -p list, the port of a URL
    (80/443 without one) or host:port, or the port whose playbook step it did. 'scan'
    for a port scan of the default or all ports."""
    cmd, prog = c.get("cmd") or "", c.get("prog")
    ports = set()
    if prog in _SCANNERS:
        pl = _port_list(_words(cmd))
        if pl is None or pl == "all":
            return "scan"
        ports |= pl
    for m in _URL_PORT.finditer(cmd):
        if m.group(2).strip("[]").lower() in keys:
            ports.add(int(m.group(3)) if m.group(3) else 443 if m.group(1).lower() == "https" else 80)
    for k in keys:
        ports |= {int(x) for x in re.findall(r"(?<![\w.-])%s:(\d{1,5})\b" % re.escape(k), cmd, re.I)}
    return ports | {port for port, ids in playbook_ids.items() if c["id"] in ids}

def _next_record(d, st, h, n, keys, running=()):
    """'next': per open port, the commands that ran against it, and the coverage scans
    still missing. What you did, not what pentrail would run."""
    cmds = _host_cmds(st, h["ip"])
    playbook_ids = {}
    for port, _, steps in _host_steps(h, st):
        playbook_ids[port] = {c["id"] for s in steps for c in _step_hits(st, h["ip"], s, cmds)}
    by_port, scans, other = {p["port"]: [] for p in h["ports"]}, [], []
    for c in cmds:
        ports = _cmd_ports(c, keys, playbook_ids)
        if ports == "scan":
            scans.append(c)
        elif ports & set(by_port):
            for port in ports & set(by_port):
                by_port[port].append(c)
        else:
            other.append(c)
    touched = sum(1 for cs in by_port.values() if cs)
    dot = f" {DIM}{SYM['dot']}{N} "
    print(f"{BOLD}{h['ip']}{N}" + "".join(f"{dot}{h[k]}" for k in ("name", "os") if h.get(k))
          + f"{dot}{len(h['ports'])} open port(s){dot}{touched} of {len(by_port)} looked at"
          + (f"{dot}{n['ports']} new from 1-enum/scans/" if n["ports"] else ""))
    for r in running:
        print(_running_line(st, r))
    def line(c):
        rc = c.get("rc")
        return (f"{'':<11}{C}#{c['id']:<4}{N}{DIM}{c['ts'][5:16]}{N}  "
                f"{mask_secrets(c.get('cmd') or '', st, c.get('prog'))}"
                + (f"  {DIM}by {_who(c)}" + (f": {mask_secrets(c['why'], st)}" if c.get("why") else "") + N
                   if _who(c) != "you" else "")
                + (f"  {DIM}rc {rc}{N}" if rc not in (None, 0) else ""))
    print(f"\n  {BOLD}Scans{N}")
    for c in scans:
        print(line(c))
    missing = [COVERAGE_SHORT.get(cid, title) for cid, title, _, done, _ in coverage(st, h, cmds) if not done]
    if missing:
        print(f"{'':<11}{DIM}not yet: {', '.join(missing)}{N}")
    elif not scans:
        print(f"{'':<11}{DIM}none recorded{N}")
    for p in sorted(h["ports"], key=lambda p: (p["port"], p["proto"])):
        port = f"{p['port']}/{p['proto']}"
        print(f"\n  {G}{port}{N}{'':<{max(1, 9 - len(port))}}{BOLD}{p['service'] or 'unknown'}{N}"
              + (f"  {DIM}{p['version'][:60]}{N}" if p.get("version") else ""))
        for c in by_port[p["port"]]:
            print(line(c))
        if not by_port[p["port"]]:
            print(f"{'':<11}{DIM}nothing yet{N}")
    if other:
        print(f"\n  {BOLD}Other{N}")
        for c in other:
            print(line(c))
    print(f"\n{DIM}Output of a command: pentrail show <id>   the standard steps per port: pentrail next --steps{N}")

def _next_steps(d, st, h, n, running=()):
    """'next --steps': the standard enumeration steps per open port as commands, done
    ones dimmed with the ids of the commands that did them."""
    legacy, cmds = _legacy_log(d), _host_cmds(st, h["ip"])
    ports = sorted(h["ports"], key=lambda p: p["port"])           # the same order as _host_steps
    def state_of(s):
        hits = _step_hits(st, h["ip"], s, cmds)
        return bool(hits) or _step_done(st, h["ip"], s, legacy, cmds), [c["id"] for c in hits]
    plan = [(p, svc, [(s, *state_of(s)) for s in steps]) for p, (_, svc, steps) in zip(ports, _host_steps(h, st))]
    mine = _own_steps_for(st, h)
    cov = coverage(st, h, cmds)
    total = sum(len(steps) for _, _, steps in plan) + len(cov)
    done = sum(dn for _, _, steps in plan for _, dn, _ in steps) + sum(1 for x in cov if x[3])
    dot = f" {DIM}{SYM['dot']}{N} "
    print(f"{BOLD}{h['ip']}{N}" + "".join(f"{dot}{h[k]}" for k in ("name", "os") if h.get(k))
          + f"{dot}{len(h['ports'])} open port(s){dot}{done} of {total} steps done"
          + (f"{dot}{n['ports']} new from 1-enum/scans/" if n["ports"] else ""))
    for r in running:
        print(_running_line(st, r))
    # one line per step: open steps as the command to run, done ones dimmed with the
    # ids of the commands that did them (pentrail show <id>)
    def step_line(text, dn, ids):
        if not dn:
            return f"{'':<11}{text}"
        return f"     {DIM}done  {text}" + (f"  #{', #'.join(map(str, ids[-3:]))}" if ids else "") + N
    untouched = []
    for p, svc, steps in plan:
        port = f"{p['port']}/{p['proto']}"
        print(f"\n  {G}{port}{N}{'':<{max(1, 9 - len(port))}}{BOLD}{svc}{N}"
              + (f"  {DIM}{p['version'][:60]}{N}" if p.get("version") else ""))
        if not steps:
            print(f"{'':<11}{DIM}no standard playbook: enumerate it by hand{N}")
            continue
        for s, dn, ids in sorted(steps, key=lambda x: x[1]):
            print(step_line(s, dn, ids) + (f"  {DIM}your step S{mine[s]['id']}{N}" if s in mine else ""))
        if not any(dn for _, dn, _ in steps):
            untouched.append(f"{p['port']}/{svc}")
    print(f"\n  {BOLD}Coverage{N}  {DIM}what the per-port steps cannot see{N}")
    for _, title, step, dn, ids in sorted(cov, key=lambda x: x[3]):
        print(step_line(title if dn else f"{DIM}{title}:{N} {step}", dn, ids))
    print()
    nxt = _next_up(d, st, h)
    if nxt:
        print(f"{C}Next{N}       {nxt}")
    if untouched and done:
        print(f"{Y}Untouched{N}  {', '.join(untouched)}  {DIM}often where the way in is{N}")
    elif done and not untouched:
        print(f"{DIM}Every service has been started on. Stuck? A full port scan, vhosts and UDP, "
              f"then 'pentrail vectors' and your notes.{N}")

# ----------------------------------------------------------------------------- rounds and your own steps
# A round is the harness without an AI: the steps of 'next' not done yet, each checked
# against the PeTe rules and run one by one through 'pentrail shot' after one go from you.
# allow (or no rule) runs, ask asks you per step, deny never runs; interactive tools,
# placeholders and missing files or tools are left for you. The rules hold for whatever
# runs without you typing it, so a round may do no more than PeTe may.
ROUND_COLOUR = {"run": "G", "ask": "Y", "hand": "DIM", "never": "R", "skip": "DIM"}

def _held_rate(cmd, rate):
    """A scan with its packet rate held at max_scan_rate (nmap --min-rate/--max-rate,
    masscan --rate/--max-rate); anything else as it is."""
    if not str(rate).isdigit() or prog_of(cmd) not in ("nmap", "masscan"):
        return cmd
    top = int(rate)
    return re.sub(r"(--(?:min-rate|max-rate|rate)[ =])(\d+)",
                  lambda m: m.group(1) + str(min(int(m.group(2)), top)), cmd)

def _round_kind(d, text, rules):
    """(kind, why, [argv per command], line) for one step: never (a deny rule), hand (an
    interactive tool, a <placeholder>, a list file or tool that is not there), ask (an
    ask rule), else run. A '  # hint' is dropped; 'a && b' is two commands."""
    body = re.split(r"\s+#\s", text, maxsplit=1)[0].strip()
    parts = [x.strip() for x in re.split(r"\s+&&\s+", body) if x.strip()]
    rate, notes = rules.get("max_scan_rate", ""), []
    for i, part in enumerate(parts):
        held = _held_rate(part, rate)
        if held != part:
            parts[i] = held
            notes.append(f"rate held at {rate} (max_scan_rate)")
    line = " && ".join(parts)
    found = [pete_rule_for(part, rules) for part in parts]
    deny = [r for r, v in found if v == "deny"]
    if deny:
        return "never", f"{deny[0]}: deny", [], line
    cmds = []
    for part in parts:
        try:
            words = ["sh", "-c", part] if _SHELL_SYNTAX.search(part) else shlex.split(part)
        except ValueError:
            return "hand", "its quotes do not close", [], line
        cmds.append(words)
    hole = re.search(r"<[A-Za-z][\w .-]*>", line)
    if hole:
        return "hand", f"fill in {hole.group(0)}", cmds, line
    for part, words in zip(parts, cmds):
        prog = prog_of(part)
        if prog in INTERACTIVE:
            return "hand", "interactive", cmds, line
        if prog and not shutil.which(prog):
            return "hand", f"{prog} is not installed", cmds, line
        lists = [w for w in words if re.fullmatch(r"[\w.-]+\.(?:txt|lst)", w) and not (Path(d) / w).exists()]
        if lists:
            return "hand", f"needs {lists[0]}", cmds, line
    ask = [r for r, v in found if v == "ask"]
    if ask:
        return "ask", "; ".join([f"{ask[0]}: ask"] + notes), cmds, line
    return "run", "; ".join(notes), cmds, line

def round_steps(d, st, h, rules=None):
    """The steps a round would take on a host: every step of 'next' not done yet, with
    its kind (run, ask, hand, never), why, the commands it runs and the reason it gets."""
    rules = dict(RULE_DEFAULTS, **(pete_rules(d) or {})) if rules is None else rules
    out = []
    for s in next_plan(d, st, h)["steps"]:
        if s["done"]:
            continue
        if s["source"] == "coverage":
            title, reason = COVERAGE_SHORT.get(s["id"], s["title"]), s["title"]
        else:
            title = f"{s['port']} {s['service']}" + (f" {s['own']}" if s.get("own") else "")
            reason = s.get("why") or f"standard step for {s['service']} on {s['port']}"
        kind, why, cmds, line = _round_kind(d, s["step"], rules)
        out.append({"n": len(out) + 1, "title": title, "kind": kind, "why": why, "cmds": cmds,
                    "line": line, "reason": reason})
    return out

def _round_print(h, n, steps):
    dot = f" {DIM}{SYM['dot']}{N} "
    print(f"{BOLD}{h['ip']}{N}{dot}round {n}{dot}{len(steps)} step(s) not done yet, checked against the PeTe rules")
    w = max(len(s["title"]) for s in steps)
    for s in steps:
        col = globals()[ROUND_COLOUR[s["kind"]]]
        print(f"  {s['n']:>2}  {col}{s['kind']:<5}{N}  {s['title']:<{w}}  {s['line']}"
              + (f"  {DIM}{s['why']}{N}" if s["why"] else ""))
    count = {k: sum(1 for s in steps if s["kind"] == k) for k in ROUND_COLOUR}
    print(f"{DIM}run {count['run']} after your go {SYM['dot']} ask {count['ask']}, one at a time "
          f"{SYM['dot']} hand {count['hand']}, yours to run {SYM['dot']} never {count['never']}{N}")

def add_note(st, text, host="", by=None):
    """A note into the state (the caller saves it). Returns its number, never reused."""
    nid = max([n["id"] for n in st["notes"]] + [st.get("note_seq", 0)]) + 1
    st["note_seq"] = nid
    st["notes"].append({"id": nid, "text": text, "host": host, "phase": st.get("phase", "enum"),
                        "ts": _now(), "by": by})
    return nid

def _round_run(d, h, n, steps, tty):
    """Run a round's steps through 'pentrail shot', then record it: in state.json, as a
    note on the host and in the logbook."""
    base, env, start = shlex.split(_hook_bin()), dict(os.environ, PENTRAIL_PROJECT=str(d)), _now()
    log_event("round", f"round {n} on {h['ip']}: started by you, "
              + ", ".join(f"{k} {sum(1 for s in steps if s['kind'] == k)}" for k in ("run", "ask", "hand", "never")), d)
    outcome, stopped = {}, False
    try:
        for s in steps:
            if s["kind"] not in ("run", "ask"):
                continue
            if s["kind"] == "ask":
                if not tty:
                    outcome[s["n"]] = "waits for you"
                    continue
                if not confirm(f"{s['n']}. {s['line']}  ({s['why']}). Run it?"):
                    outcome[s["n"]] = "declined"
                    continue
            print(f"\n{C}{s['n']:>2}{N}  {BOLD}{s['title']}{N}  {DIM}{s['line']}{N}")
            for words in s["cmds"]:
                label = re.sub(r"[^A-Za-z0-9._-]", "-", f"round{n}-{prog_of(' '.join(words)) or 'step'}")[:40]
                rc = subprocess.run(base + ["shot", "-q", "-l", label, "--why", f"round {n}: {s['reason']}"[:200],
                                            "--", *words], cwd=str(d), env=env).returncode
                if rc:
                    outcome[s["n"]] = "blocked by the scope guard" if rc == 3 else f"exit {rc}"
                    break
            outcome.setdefault(s["n"], "ran")
    except KeyboardInterrupt:
        stopped = True
        print()
        warn(f"Round {n} stopped. What ran is recorded.")
    for s in steps:
        outcome.setdefault(s["n"], {"hand": "by hand", "never": "never here", "skip": "left out"}.get(s["kind"], "not reached"))
    with locked(d):
        st = load_state(d)
        ids = [c["id"] for c in st["commands"]
               if c.get("ts", "") >= start and (c.get("why") or "").startswith(f"round {n}: ")]
        st.setdefault("rounds", []).append({
            "n": n, "host": h["ip"], "ts": start, "by": "", "ids": ids, "stopped": stopped,
            "steps": [{"n": s["n"], "title": s["title"], "line": s["line"], "kind": s["kind"],
                       "outcome": outcome[s["n"]]} for s in steps]})
        groups = {}
        for s in steps:
            groups.setdefault(outcome[s["n"]], []).append(s["title"])
        text = f"Round {n} (pentrail round): " + "; ".join(f"{k}: {', '.join(v)}" for k, v in groups.items())
        if ids:
            text += f". Commands #{', #'.join(map(str, ids))}. Again: pentrail runbook --ids {','.join(map(str, ids))}"
        add_note(st, text, h["ip"] if _find_host(st, h["ip"]) else "")
        save_state(d, st)
    log_event("round", f"round {n} on {h['ip']}: {len(ids)} command(s) recorded"
              + (f" (#{', #'.join(map(str, ids))})" if ids else "") + (", stopped" if stopped else ""), d)
    print()
    ok(f"Round {n} on {h['ip']}: {sum(1 for v in outcome.values() if v == 'ran')} step(s) ran, "
       f"{len(ids)} command(s) recorded" + (f" (#{', #'.join(map(str, ids))})" if ids else ""))
    for k, v in groups.items():
        if k != "ran":
            print(f"  {DIM}{k:<26}{N} {', '.join(v)}")
    if ids:
        print(f"  {DIM}{'again':<26}{N} pentrail runbook --ids {','.join(map(str, ids))}")

def cmd_round(args):
    """A round without AI: the steps of 'next' not done yet, checked against the PeTe
    rules, run through 'pentrail shot' on your go. No lock here: each shot takes it."""
    d = require_engagement()
    st = load_state(d)
    target = args.host or st.get("target") or current_target()
    if not target:
        die("No active box: pentrail round <host>, or set one with pentrail target <host>")
    h = _find_host(st, target)
    if not h:
        if args.host:
            die(f"Unknown host {args.host} (see 'pentrail hosts')")
        h = host_entry(target)                      # known only as the target: the scans to start with
    try:
        skip = {int(x.strip().lstrip("#")) for x in (args.skip or "").split(",") if x.strip()}
    except ValueError:
        die("--skip takes step numbers: --skip 3,5")
    n = 1 + sum(1 for r in st.get("rounds", []) if r.get("host") == h["ip"])
    steps = round_steps(d, st, h)
    if not steps:
        info(f"Nothing left for a round on {h['ip']}: every step of 'pentrail next --steps' is done.")
        return
    for s in steps:
        if s["n"] in skip:
            s["kind"], s["why"] = "skip", "you left it out"
    _round_print(h, n, steps)
    by, tty = actor(), sys.stdin.isatty() and sys.stdout.isatty()
    if not any(s["kind"] in ("run", "ask") for s in steps):
        return
    if by and (args.go or tty):
        log_event("scope", f"blocked: pentrail round  [a round runs on the tester's go, as {by}]", d, by)
        err(f"BLOCKED: a round runs steps on the tester's go, and this runs as {by}. "
            "PeTe runs its rounds itself, one shot per step.")
        sys.exit(3)
    if not args.go:
        if not tty:
            print(f"{DIM}pentrail round{' ' + args.host if args.host else ''} --go runs it.{N}")
            return
        if not confirm(f"Run round {n} now?"):
            return
    _round_run(d, h, n, steps, tty)

@with_lock
def cmd_step(args):
    """Your own steps in this project: list them, add one for a port or service, remove one."""
    d = require_engagement()
    st = load_state(d)
    act, rest = (args.action or "list").lower(), list(args.rest or [])
    steps = st.setdefault("steps", [])
    if act in ("list", "ls"):
        if not steps:
            info("No steps of your own in this project yet.")
            print(f"{DIM}{STEP_USAGE}{N}")
            return
        print(f"{BOLD}Your steps{N} {DIM}{SYM['dot']} {d.name} {SYM['dot']} in next --steps, PeTe's plan and pentrail round{N}")
        for s in steps:
            print(f"  {B}S{s['id']}{N}  {s['on']:<12} {s['cmd']}" + (f"  {DIM}{s['why']}{N}" if s.get("why") else ""))
        return
    if act not in ("add", "rm", "remove", "del"):
        die(STEP_USAGE)
    by = actor()
    if by:
        log_event("scope", f"blocked: pentrail step {act}  [your steps are yours, as {by}]", d, by)
        err(f"BLOCKED: the steps in a project are the tester's to add or remove, and this runs as {by}.")
        sys.exit(3)
    if act == "add":
        why = ""
        if "--why" in rest:
            i = rest.index("--why")
            why, rest = " ".join(rest[i + 1:i + 2]), rest[:i] + rest[i + 2:]
        if len(rest) < 2:
            die(STEP_USAGE)
        on, cmd = rest[0].lower(), " ".join(rest[1:]).strip()
        if not (on.isdigit() and 0 < int(on) < 65536) and not re.fullmatch(r"[a-z][a-z0-9._-]{0,30}", on):
            die(f"{rest[0]!r} is not a port or a service name (ssh, http, smb, microsoft-ds, web, ...)")
        if not re.search(r"\{(?:t|url|name)\}", cmd):
            die("A step needs the host in it: {t} (the IP), {name} (its hostname, else the IP) or {url} "
                "(scheme://IP:port); {p} is the port.")
        cmd, hidden = redact_text(cmd)
        if hidden:
            warn("A secret of yours was in it and is masked; use {{jwt}} or {{cookie}} for a token.")
        sid = max([s["id"] for s in steps] + [st.get("step_seq", 0)]) + 1
        st["step_seq"] = sid
        steps.append({"id": sid, "on": on, "cmd": cmd, "why": clean_why(why), "ts": _now()})
        save_state(d, st)
        log_event("step", f"S{sid} on {on}: {cmd}", d)
        ok(f"Step S{sid} on {on}: {cmd}")
        print(f"    {DIM}for every host with {on} open: next --steps, PeTe's plan and pentrail round{N}")
        return
    sid = (rest[0] if len(rest) == 1 else "").upper().lstrip("S")
    hit = [s for s in steps if sid.isdigit() and s["id"] == int(sid)]
    if not hit:
        die(f"No step {rest[0] if rest else ''} here (pentrail step lists them)" if rest else STEP_USAGE)
    steps.remove(hit[0])
    save_state(d, st)
    log_event("step", f"S{sid} removed: {hit[0]['cmd']}", d)
    ok(f"Step S{sid} removed. What it ran stays in the record.")

# ----------------------------------------------------------------------------- repo: scan a local repo, report improvements
# Read-only, static analysis of a local repo or folder you own. It never runs the
# code; it reads the files, counts them, finds dependency manifests, TODO/FIXME
# markers and lines that look like secrets (the value is masked, never stored),
# and writes a Markdown code-review report with concrete improvements. PeTe can
# then expand those into patches. The report masks secrets and goes through
# redact_text, so nothing an assistant reads afterwards holds a credential.
REPO_SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
                  "env", "dist", "build", ".mypy_cache", ".pytest_cache", ".ruff_cache",
                  ".idea", ".vscode", ".tox", "target", "vendor", ".next", ".nuxt", ".cache",
                  "site-packages", ".gradle", "Pods", ".terraform", "coverage", ".parcel-cache"}
REPO_LANGS = {
    ".py": "Python", ".pyi": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".jsx": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript", ".go": "Go", ".rs": "Rust",
    ".java": "Java", ".kt": "Kotlin", ".rb": "Ruby", ".php": "PHP", ".c": "C", ".h": "C/C++ header",
    ".cc": "C++", ".cpp": "C++", ".cs": "C#", ".swift": "Swift", ".scala": "Scala", ".sh": "Shell",
    ".bash": "Shell", ".zsh": "Shell", ".ps1": "PowerShell", ".sql": "SQL", ".html": "HTML",
    ".css": "CSS", ".scss": "CSS", ".vue": "Vue", ".svelte": "Svelte", ".lua": "Lua", ".r": "R",
    ".dart": "Dart", ".ex": "Elixir", ".exs": "Elixir", ".clj": "Clojure", ".yml": "YAML",
    ".yaml": "YAML", ".toml": "TOML",
}
REPO_MANIFESTS = {
    "requirements.txt": "Python (pip)", "pyproject.toml": "Python", "setup.py": "Python",
    "Pipfile": "Python (pipenv)", "poetry.lock": "Python (poetry)", "package.json": "Node.js",
    "yarn.lock": "Node.js (yarn)", "pnpm-lock.yaml": "Node.js (pnpm)", "go.mod": "Go",
    "Cargo.toml": "Rust", "Gemfile": "Ruby", "composer.json": "PHP", "pom.xml": "Java (Maven)",
    "build.gradle": "Java/Kotlin (Gradle)", "Dockerfile": "Docker", "docker-compose.yml": "Docker Compose",
}
_REPO_MARKER = re.compile(r"\b(TODO|FIXME|XXX|HACK|BUG)\b")
_REPO_SECRET = [
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("Hard-coded secret", re.compile(r"(?i)\b(?:api[_-]?key|secret|token|passwd|password)\b\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
]
REPO_LONG_FILE = 800
REPO_MAX_FILE_BYTES = 2_000_000

def _repo_mask(s):
    """Enough to find it in the file, never the secret itself."""
    s = s.strip().strip("'\"")
    return (s[:3] + "…" + f"[{len(s)} chars]") if len(s) > 6 else "…"

def _repo_within(path, parent):
    try:
        Path(path).resolve().relative_to(Path(parent).resolve())
        return True
    except (ValueError, OSError):
        return False

def _repo_git(root):
    out = {}
    try:
        for key, cmd in (("branch", ["rev-parse", "--abbrev-ref", "HEAD"]),
                         ("commit", ["log", "-1", "--format=%h %s"]),
                         ("dirty", ["status", "--porcelain"])):
            r = subprocess.run(["git", "-C", str(root)] + cmd,
                               capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                out[key] = r.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return {}
    if "dirty" in out:
        n = len([x for x in out["dirty"].splitlines() if x.strip()])
        out["dirty"] = "clean" if not n else f"{n} uncommitted change(s)"
    return out

def _repo_note_file(fn, low, rel, has, manifests):
    """Set the project-health flags and record a dependency manifest from a filename."""
    if low.startswith("readme"):
        has["readme"] = True
    if low.startswith(("license", "licence")) or low == "copying":
        has["license"] = True
    if fn == ".gitignore":
        has["gitignore"] = True
    if low.startswith("dockerfile"):
        has["docker"] = True
    if "test" in low or low.endswith(("_test.go", ".spec.ts", ".spec.js", ".test.js", ".test.ts")):
        has["tests"] = True
    if fn in REPO_MANIFESTS:
        manifests.append((rel, REPO_MANIFESTS[fn]))

def _repo_text_lines(fp):
    """The lines of a readable text file, or None for a symlink, non-file, oversized or
    binary path - so the caller never reads a target's bytes as code."""
    try:
        if fp.is_symlink() or not fp.is_file() or fp.stat().st_size > REPO_MAX_FILE_BYTES:
            return None
        raw = fp.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8", "replace").splitlines()

def _repo_sniff_line(rel, i, ln, markers, secrets):
    """Record a TODO/FIXME marker and a secret-looking token on one line (value masked). A
    marker on a line that also holds a secret is kept with the secret masked."""
    hit = next(((kind, sm) for kind, pat in _REPO_SECRET for sm in [pat.search(ln)] if sm), None)
    if len(markers) < 200:
        m = _REPO_MARKER.search(ln)
        if m:
            text = ln.replace(hit[1].group(0), _repo_mask(hit[1].group(0))) if hit else ln
            markers.append((f"{rel}:{i}", m.group(1), text.strip()[:120]))
    if len(secrets) < 100 and hit:
        secrets.append((f"{rel}:{i}", hit[0], _repo_mask(hit[1].group(0))))

def _repo_scan(root):
    """Walk a local folder (standard library only). Returns a facts dict:
    inventory, manifests, markers, masked secrets, long files and what is missing."""
    root = Path(root)
    langs, total_files, total_loc = {}, 0, 0
    biggest, markers, secrets, long_files, manifests = [], [], [], [], []
    has = {"readme": False, "license": False, "tests": False, "ci": False,
           "docker": False, "gitignore": False}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [x for x in dirnames if x not in REPO_SKIP_DIRS]
        if "state.json" in filenames and "0-scope" in dirnames:     # a pentrail project: never its secret store
            dirnames[:] = [x for x in dirnames if x not in ("loot", ".browser")]
            filenames = [f for f in filenames if f != "state.json"]
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/").lower()
        if "test" in rel_dir or "spec" in rel_dir:
            has["tests"] = True
        if rel_dir.endswith(".github/workflows") or "/.github/workflows" in "/" + rel_dir:
            has["ci"] = True
        for fn in filenames:
            fp = Path(dirpath) / fn
            rel = os.path.relpath(fp, root).replace(os.sep, "/")
            _repo_note_file(fn, fn.lower(), rel, has, manifests)
            lines = _repo_text_lines(fp)
            if lines is None:
                continue
            lang = REPO_LANGS.get(fp.suffix.lower())
            if lang:
                total_files += 1
                total_loc += len(lines)
                e = langs.setdefault(lang, [0, 0])
                e[0] += 1
                e[1] += len(lines)
                biggest.append((len(lines), rel))
                if len(lines) >= REPO_LONG_FILE:
                    long_files.append((len(lines), rel))
            for i, ln in enumerate(lines, 1):
                _repo_sniff_line(rel, i, ln, markers, secrets)
    biggest.sort(reverse=True)
    long_files.sort(reverse=True)
    return {"root": str(root), "total_files": total_files, "total_loc": total_loc,
            "langs": langs, "biggest": biggest[:10], "markers": markers, "secrets": secrets,
            "long_files": long_files[:15], "manifests": manifests, "has": has,
            "git": _repo_git(root)}

def _repo_improvements(scan):
    """Heuristic improvements from the facts; PeTe turns the real ones into patches."""
    out, h = [], scan["has"]
    if scan["secrets"]:
        out.append(("High", "Remove secrets from the source",
                    f"{len(scan['secrets'])} line(s) look like a key, token or password. Rotate "
                    "them, move them to environment variables or a secret manager, and git-ignore the files."))
    if not h["tests"]:
        out.append(("High", "Add automated tests", "No test files or test folder found. Start with the critical paths."))
    if not h["readme"]:
        out.append(("Medium", "Add a README", "No README found. Say what it is, how to run it and how to contribute."))
    if not h["license"]:
        out.append(("Medium", "Add a LICENSE", "No license file; without one the code is 'all rights reserved' by default."))
    if scan["long_files"]:
        top = scan["long_files"][0]
        out.append(("Medium", "Split very large files",
                    f"{len(scan['long_files'])} file(s) over {REPO_LONG_FILE} lines, largest "
                    f"{top[1]} ({top[0]} lines). Break them into focused modules."))
    if not h["gitignore"]:
        out.append(("Low", "Add a .gitignore", "No .gitignore; build output and secrets can end up committed."))
    if not h["ci"]:
        out.append(("Low", "Add CI", "No .github/workflows found. Run tests and linters on every push."))
    if scan["markers"]:
        out.append(("Low", "Triage TODO/FIXME markers",
                    f"{len(scan['markers'])} marker(s) in the code. Turn the real ones into tracked issues."))
    order = {"High": 0, "Medium": 1, "Low": 2}
    out.sort(key=lambda x: order.get(x[0], 3))
    return out

def _repo_report_md(name, scan):
    def yn(b):
        return "yes" if b else "**no**"
    L = [f"# Code review - {name}", "",
         f"_Scanned {scan['root']} on {datetime.now():%Y-%m-%d %H:%M}. Static and read-only; "
         "the facts come from the files, the improvements are suggestions to confirm._", ""]
    g = scan["git"]
    if g:
        L += [f"**Git**: {g.get('branch', '?')} @ {g.get('commit', '?')} - {g.get('dirty', '?')}", ""]
    h = scan["has"]
    L += ["## Overview", "",
          f"- {scan['total_files']} source files, {scan['total_loc']} lines of code",
          f"- README {yn(h['readme'])} · LICENSE {yn(h['license'])} · tests {yn(h['tests'])} "
          f"· CI {yn(h['ci'])} · .gitignore {yn(h['gitignore'])}", ""]
    if scan["langs"]:
        L += ["## Languages", "", "| Language | Files | Lines |", "|---|--:|--:|"]
        for lang, fl in sorted(scan["langs"].items(), key=lambda x: -x[1][1]):
            L.append(f"| {lang} | {fl[0]} | {fl[1]} |")
        L.append("")
    if scan["manifests"]:
        L += ["## Dependencies / manifests", ""]
        L += [f"- `{rel}` - {eco}" for rel, eco in scan["manifests"]]
        L.append("")
    imp = _repo_improvements(scan)
    L += ["## Improvements", ""]
    if not imp:
        L.append("Nothing flagged by the heuristics. Ask PeTe for a deeper review.")
    else:
        L += [f"- **[{pr}] {title}** - {detail}" for pr, title, detail in imp]
    L.append("")
    if scan["secrets"]:
        L += ["## Potential secrets  (values masked)", ""]
        L += [f"- `{loc}` - {kind}: `{masked}`" for loc, kind, masked in scan["secrets"][:50]]
        L.append("")
    if scan["biggest"]:
        L += ["## Largest files", ""]
        L += [f"- `{rel}` - {loc} lines" for loc, rel in scan["biggest"]]
        L.append("")
    if scan["markers"]:
        L += ["## TODO / FIXME markers", ""]
        L += [f"- `{loc}` {kind}: {text}" for loc, kind, text in scan["markers"][:40]]
        if len(scan["markers"]) > 40:
            L.append(f"- … and {len(scan['markers']) - 40} more")
        L.append("")
    return "\n".join(L) + "\n"

def _repo_list(d):
    repos = load_state(d).get("repos", [])
    if not repos:
        info("No repos scanned in this project yet.")
        print(f"{DIM}pentrail repo scan <path> [--name NAME]{N}")
        return
    print(f"{BOLD}Repos{N} {DIM}{SYM['dot']} {d.name}{N}")
    for r in repos:
        print(f"  {B}{r['name']}{N}  {DIM}{r['path']}{N}")
        print(f"    {r.get('files', 0)} files, {r.get('loc', 0)} loc, "
              f"{len(r.get('issues', []))} improvement(s)  {DIM}scanned {r.get('scanned', '?')}{N}")

def _repo_report_path(d, want):
    want = (want or "").strip()
    hit = [r for r in load_state(d).get("repos", []) if not want or r["name"] == want]
    if not hit:
        die(f"No scanned repo {want!r} (pentrail repo list)" if want
            else "No repos yet; pentrail repo scan <path>")
    f = d / "repo" / (hit[-1]["name"] + ".md")
    if not f.exists():
        die(f"Report missing; re-run pentrail repo scan {hit[-1]['path']}")
    print(str(f))

def _repo_resolve_target(d, args):
    """The folder to scan and the report name, or die/exit 3: refuses a non-folder, the
    project's secret store, and a name with odd characters."""
    if not args.path:
        die("Usage: pentrail repo scan <path> [--name NAME]")
    root = Path(os.path.expanduser(args.path)).resolve()
    if not root.is_dir():
        die(f"Not a folder: {args.path}")
    for store in (d / "loot", d / ".browser"):
        if root == store.resolve() or _repo_within(root, store):
            log_event("scope", f"blocked: repo scan of {root} (secret store)", d, actor())
            err("BLOCKED: that path is the project's secret store (loot/ or .browser/); "
                "pentrail will not copy credentials into a report.")
            sys.exit(3)
    name = args.name or root.name
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,60}", name):
        die("--name takes letters, digits, dot, dash or underscore (1-60 chars)")
    return root, name

def _repo_record(d, name, root, scan, imp):
    """Write the report and remember the repo in state; one scan per name."""
    out = d / "repo"
    out.mkdir(parents=True, exist_ok=True)
    f = out / (name + ".md")
    _atomic_write(f, mask_secrets(redact_text(_repo_report_md(name, scan))[0], load_state(d)))   # PeTe reads it
    with locked(d):
        st = load_state(d)
        repos = st.setdefault("repos", [])
        repos[:] = [r for r in repos if r["name"] != name]
        repos.append({"name": name, "path": str(root), "added": _now(), "scanned": _now(),
                      "files": scan["total_files"], "loc": scan["total_loc"],
                      "langs": {k: v[0] for k, v in scan["langs"].items()},
                      "issues": [f"[{p}] {t}" for p, t, _ in imp], "secrets": len(scan["secrets"])})
        save_state(d, st)
    return f

def _repo_do_scan(d, args):
    root, name = _repo_resolve_target(d, args)
    info(f"Scanning {root} …")
    scan = _repo_scan(root)
    imp = _repo_improvements(scan)
    f = _repo_record(d, name, root, scan, imp)
    log_event("repo", f"scanned {name}: {scan['total_files']} files, {len(imp)} improvement(s)"
              + (f", {len(scan['secrets'])} possible secret(s)" if scan["secrets"] else ""), d)
    ok(f"Scanned {name}: {scan['total_files']} files, {scan['total_loc']} loc")
    if scan["secrets"]:
        warn(f"{len(scan['secrets'])} line(s) look like secrets - see the report (values masked).")
    for p, t, _ in imp[:6]:
        col = Y if p == "High" else (C if p == "Medium" else DIM)
        print(f"  {col}[{p}]{N} {t}")
    print(f"{DIM}Report: {f}{N}")

def cmd_repo(args):
    """Scan a local repo or folder and write a code-review report with improvements.
    Static and read-only: it reads your files, never runs them. Spotted secrets are
    masked. repo scan <path> [--name NAME] | repo list | repo report [name]."""
    d = require_engagement()
    act = (args.action or "list").lower()
    if act in ("list", "ls"):
        _repo_list(d)
    elif act == "report":
        _repo_report_path(d, args.path)
    elif act == "scan":
        _repo_do_scan(d, args)
    else:
        die("Usage: pentrail repo scan <path> [--name NAME]  |  repo list  |  repo report [name]")

# ----------------------------------------------------------------------------- trace: what ran, by whom
# What every command did, for you and for an AI assistant working next to you:
# 'seen' answers "was this already run against that host?", 'trace' lists what ran
# per host, 'show' prints one command's recorded output. A command still running (a
# shot in flight, the command in your capture right now) counts too, so neither of
# you starts the same scan twice.
RUNNING_FILE = ".pentrail-running.json"

def _running_file(d):
    try:
        data = json.loads((Path(d) / RUNNING_FILE).read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}

def _exit_on_sigterm():
    """'pentrail panic' sends SIGTERM to the shots and browser sessions in flight. Python's
    default is to die on the spot, which leaves the tool they started running as an orphan.
    As SystemExit instead, 'finally' blocks run: subprocess.run kills the child it waits on,
    the browser closes its Firefox, and the running list is cleaned up."""
    import signal
    try:
        signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(128 + signum))
    except (ValueError, OSError):        # not the main thread: keep the default
        pass

def _running_mark(d, entry):
    """Put this process's shot on the project's list of running commands, or take it
    off (entry None). Entries of processes that are gone are dropped on the way."""
    with locked(d):
        data = {k: v for k, v in _running_file(d).items() if k.isdigit() and int(k) != os.getpid()
                and isinstance(v, dict) and process_alive(int(k))}
        if entry is not None:
            data[str(os.getpid())] = entry
        f = Path(d) / RUNNING_FILE
        try:
            if data:
                _atomic_write(f, json.dumps(data, indent=1) + "\n")
            else:
                f.unlink(missing_ok=True)
        except OSError:
            pass

def _capture_running(d):
    """The command running right now in your capture of this project: the last
    command-start marker in its recording with no end marker after it."""
    m = _read_marker()
    if not m or not process_alive(m.get("pid")) or \
            str(Path(m.get("eng", "")).resolve()) != str(Path(d).resolve()):
        return None
    try:
        with open(m["file"], "rb") as fh:
            fh.seek(int(m.get("parsed", 0)))
            data = fh.read()
    except (OSError, ValueError, KeyError):
        return None
    key = m.get("key")
    tag = b"\x1b_pentrail:" + (key.encode() + b":" if key else b"") + b"B:"
    b = data.rfind(tag)
    close = data.find(b"\x1b\\", b) if b >= 0 else -1
    if close < 0 or data.find(_end_tag(key), b) >= 0:
        return None
    seg = _decode_begin(data[b + len(tag):close].decode("ascii", "replace"))
    if not seg or not seg["typed"].strip() or re.match(r"\s*pentrail\b", seg["typed"]):
        return None
    cmd = expand_vars(seg["typed"], dict(project_env(d), **seg["values"])).strip()
    return {"pid": m["pid"], "cmd": redact_text(cmd)[0], "via": m.get("by", ""), "source": "capture",
            "label": m.get("label", ""), "since": datetime.fromtimestamp(seg["ts"]).strftime("%Y-%m-%d %H:%M:%S")}

def running_now(d):
    """What runs on this project right now: shots in flight (yours or an AI
    assistant's) and the command in your capture, oldest first."""
    out = [dict(r, pid=int(k)) for k, r in _running_file(d).items()
           if k.isdigit() and isinstance(r, dict) and process_alive(int(k))]
    cap = _capture_running(d)
    if cap:
        out.append(cap)
    for r in out:
        r["prog"] = prog_of(r.get("cmd", ""))
        r["hosts"] = [t["host"] for t in hosts_in_command(r.get("cmd", "")) if not t["excluded"] and not t["header"]]
    return sorted(out, key=lambda r: r.get("since", ""))

# Password-like arguments per tool, on top of --password=... and friends
_SECRET_OPTS = {
    "-p": ("netexec", "nxc", "crackmapexec", "cme", "hydra", "medusa", "sshpass", "evil-winrm", "smbmap",
           "rdesktop", "bloodhound-python", "certipy", "enum4linux", "kerbrute"),
    "-H": ("netexec", "nxc", "crackmapexec", "cme", "evil-winrm", "smbmap"),
    "-w": ("ldapsearch",),
}
_VAL = r"(?:'[^']*'|\"[^\"]*\"|\S+)"

def mask_secrets(text, st=None, prog=""):
    """Text for JSON and for an AI assistant: your redacted secrets, the credentials
    pentrail stored, and password-like arguments become [secret]."""
    if not text:
        return text or ""
    text = redact_text(text)[0]
    known = {s for s in (_secrets(st) if st else []) if len(s) >= 3}
    if known:
        text = SECRET_TOKEN.sub(lambda m: "[secret]" if m.group(0) in known else m.group(0), text)
    text = re.sub(r"(?i)(--?(?:pass(?:word)?|passwd|pwd|hashes|nthash|lmhash|aes-?key|secret|token|api-?key)"
                  r"(?:\s+|=))" + _VAL, r"\1[secret]", text)
    text = re.sub(r"(?i)\b(\w*(?:pass(?:word)?|passwd|secret|token)\w*=)" + _VAL, r"\1[secret]", text)
    text = re.sub(r"(://[^/\s:@]+:)[^/\s@]+(@)", r"\1[secret]\2", text)               # URL user:pass@
    text = re.sub(r"(?<![\w/:])([\w.\-]+(?:/[\w.\-]+)?:)[^\s@/:]+(@[\w.\-\[])", r"\1[secret]\2", text)  # dom/user:pass@host
    text = re.sub(r"(-U\s+['\"]?[^\s%'\"]*%)[^\s'\"]+", r"\1[secret]", text)           # smbclient -U user%pass
    # the tool's own password options; with no program given (a note, a logbook line),
    # those of every tool the text names: masking a bit too much beats a leak
    progs = {prog.lower()} if prog else {w.lower() for w in re.findall(r"[A-Za-z][\w.+-]*", text)}
    if "curl" in progs:                                                                  # -u user:pass, not a URL
        text = re.sub(r"((?:-u|--user)\s+['\"]?[^\s:'\"/]+:)(?!//)[^\s'\"]+", r"\1[secret]", text)
    if progs & {"xfreerdp", "xfreerdp3", "wlfreerdp"}:
        text = re.sub(r"(/p:)\S+", r"\1[secret]", text)
    for opt, tools in _SECRET_OPTS.items():
        if progs & set(tools):
            text = re.sub(r"(\s%s\s+)%s" % (re.escape(opt), _VAL), r"\1[secret]", text)
    if progs & {"mysql", "mariadb"}:
        text = re.sub(r"(\s-p)(?=\S)" + _VAL, r"\1[secret]", text)
    return text

def cmd_source(c):
    """Where a recorded command comes from: 'capture' (a recording), 'shot', 'browser',
    or 'ingest' (a saved tool file)."""
    if c.get("prog") == "browser":
        return "browser"
    f = "/" + (c.get("file") or "").replace("\\", "/")
    if "/scans/" in f:
        return "ingest"
    if f.endswith(".log"):
        return "capture"
    if "/evidence/" in f and f.endswith((".txt", ".png", ".svg")):
        return "shot"
    return "ingest"

def _who(c):
    return c.get("via") or "you"

def _cmd_json(st, c):
    return {"id": c["id"], "ts": c["ts"], "phase": c.get("phase", ""), "by": _who(c), "source": cmd_source(c),
            "rc": c.get("rc"), "dur": c.get("dur"), "prog": c.get("prog", ""),
            "cmd": mask_secrets(c.get("cmd") or "", st, c.get("prog")), "file": c.get("file", ""),
            "shot": c.get("shot"), "hosts": c.get("hosts", []), "why": mask_secrets(c.get("why", ""), st)}

def _running_json(st, r):
    return {"running": True, "since": r.get("since", ""), "by": _who(r), "source": r.get("source", ""),
            "label": r.get("label", ""), "prog": r.get("prog", ""),
            "cmd": mask_secrets(r.get("cmd", ""), st, r.get("prog")), "hosts": r.get("hosts", [])}

def _trace_line(st, c):
    rc = "" if c.get("rc") is None else f"rc {c['rc']}"
    return (f"  {C}#{c['id']:<4}{N}{c['ts'][5:16]}  {c.get('phase', ''):<8} {_who(c):<6} {cmd_source(c):<8}"
            f"{rc:<7}{mask_secrets(c.get('cmd') or '', st, c.get('prog'))}  {DIM}{c.get('file', '')}{N}"
            + (f" {M}{SYM['shot']}{N}" if c.get("shot") else "")
            + (f"\n        {DIM}why: {mask_secrets(c['why'], st)}{N}" if c.get("why") else ""))

def _running_line(st, r):
    what = r.get("source", "") + (f" {r['label']}" if r.get("label") else "")
    return (f"  {Y}running{N}  since {r.get('since', '')[11:16]}  {_who(r):<6} {what:<16} "
            f"{mask_secrets(r.get('cmd', ''), st, r.get('prog'))}")

def _seen_hits(st, h, ip, q, cmds):
    """(how, hits, note) for 'seen': q as a coverage check (full-tcp, versions, udp,
    vhosts), a tool, an nmap NSE script, or text in the command line."""
    if q.lower() in COVERAGE:
        for cid, _, step, done, ids in coverage(st, h or host_entry(ip), cmds):
            if cid == q.lower():
                return "coverage", ([c for c in cmds if c["id"] in ids] if done else []), \
                    ("" if done else f"still to do: {step}")
        return "coverage", [], "(only for a host with a web port)"
    how, hits = match_commands(cmds, q)
    return how, hits, ""

def _nse_scripts(cmd):
    """The NSE scripts (or categories) an nmap command line runs; -sC and -A run 'default'."""
    out = []
    for m in re.finditer(r"--script(?:=|\s+)(\S+)", cmd):
        out += [x.strip("'\"") for x in m.group(1).split(",") if x.strip("'\"")]
    if any(w == "-A" or re.fullmatch(r"-s[A-Za-z]*C[A-Za-z]*", w) for w in _words(cmd)):
        out.append("default")
    return out

def match_commands(cmds, q):
    """('tool' | 'nse' | 'text', matching commands): q as a tool (the dirbusters count
    as one), else as an nmap NSE script, else as text in the command line, not inside
    a longer word ('sh' is not in /usr/share, 'raft-medium' is in raft-medium-dirs)."""
    ql = q.lower()
    group = _tool_group(ql)
    hits = [c for c in cmds if (c.get("prog") or "").lower() in group]
    if hits:
        return "tool", hits
    hits = [c for c in cmds if c.get("prog") == "nmap" and any(
        fnmatch.fnmatch(ql, s.lower()) or fnmatch.fnmatch(s.lower(), ql) for s in _nse_scripts(c.get("cmd") or ""))]
    if hits:
        return "nse", hits
    pat = re.compile(r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % re.escape(ql), re.I)
    return "text", [c for c in cmds if pat.search(c.get("cmd") or "")]

def cmd_seen(args):
    """Was this already run against a host? Exit 0 with the commands (or the one
    running now), 1 if not."""
    what = [w for w in (args.what or []) if w != "--"]
    if not what:
        die("Usage: pentrail seen <host> <tool|nse-script|text>")
    d = require_engagement()
    st = load_state(d)
    q = " ".join(what)
    h, keys = _host_keys(st, args.host)
    ip = h["ip"] if h else args.host
    cmds = _host_cmds(st, args.host)
    how, hits, note = _seen_hits(st, h, ip, q, cmds)
    test = COVERAGE_TEST.get(q.lower())
    running = [r for r in running_now(d) if _cmd_on_host(r, keys, ip)
               and (test(r) if test else match_commands([r], q)[1])]
    label = f"{q} on {ip}"
    if not hits and not running:
        info(f"{label}: not run yet." + (f"  {note}" if note else ""))
        sys.exit(1)
    if not hits and not test:
        how = match_commands(running, q)[0]          # only running: say how it matched that
    group = _tool_group(q)
    kind = {"tool": "", "nse": " (nmap script)", "text": " (in the command line)",
            "coverage": " (coverage check)"}[how]
    said = [f"run {len(hits)}x"] if hits else []
    ok(f"{label}{kind}: " + ", ".join(said + (["running now"] if running else []))
       + (f"  {DIM}({', '.join(sorted(group))} count as one){N}" if how == "tool" and len(group) > 1 else ""))
    for c in sorted(hits, key=lambda c: (c["ts"], c["id"])):
        print(_trace_line(st, c))
    for r in running:
        print(_running_line(st, r))
    if hits:
        print(f"    {DIM}read the output: pentrail show <id>{N}")

def _found_on(st, h):
    """Ids of the commands whose results landed on a host (ports, web paths, names, leads)."""
    keys = _keys(h)
    ids = {p.get("by") for p in h["ports"]}
    ids |= {w.get("by") for w in st["web"] if w["host"] in keys}
    ids |= {n.get("by") for n in st["names"] if n.get("ip") == h["ip"] or n["name"] in keys}
    ids |= {v.get("by") for v in st["vectors"] if v.get("host") in keys}
    return ids - {None}

def _by_match(c, by):
    """Did 'by' run this command? 'you' (or 'me') is you; anything else an actor's name."""
    return not by or _who(c).lower() == ("you" if by.lower() in ("you", "me") else by.lower())

def trace_groups(st, host=None, tool=None, by=None):
    """[(host, name, [commands])]: what ran against each host (or one), oldest first.
    Commands tied to no tracked host come last, under ''. 'by' keeps one actor's."""
    hosts = ([_find_host(st, host) or host_entry(host)] if host else st["hosts"])
    out, listed = [], set()
    for h in hosts:
        found, keys = _found_on(st, h), _host_keys(st, h["ip"])[1]
        cs = [c for c in st["commands"] if (c["id"] in found or _cmd_on_host(c, keys, h["ip"])) and _by_match(c, by)]
        if tool:
            cs = match_commands(cs, tool)[1]
        listed |= {c["id"] for c in cs}
        out.append((h["ip"], h.get("name", ""), sorted(cs, key=lambda c: (c["ts"], c["id"]))))
    if not host:
        rest = [c for c in st["commands"] if c["id"] not in listed and _by_match(c, by)]
        rest = match_commands(rest, tool)[1] if tool else rest
        if rest:
            out.append(("", "", sorted(rest, key=lambda c: (c["ts"], c["id"]))))
    return out

def cmd_trace(args):
    """What ran against each host: when, in which phase, by whom, from where, where
    its output is; plus what is running right now."""
    d = require_engagement()
    st = load_state(d)
    by = getattr(args, "by", None)
    groups = trace_groups(st, args.host, args.tool, by)
    if getattr(args, "sort", "old") == "new":                 # newest first within each host
        groups = [(ip, name, list(reversed(cs))) for ip, name, cs in groups]
    running = [r for r in running_now(d) if _by_match(r, by)]
    if args.host:
        h, keys = _host_keys(st, args.host)
        running = [r for r in running if _cmd_on_host(r, keys, h["ip"] if h else args.host)]
    if args.tool:
        running = [r for r in running if match_commands([r], args.tool)[1]]
    if args.json:
        print(json.dumps({"project": d.name, "host": args.host, "tool": args.tool, "by": by,
                          "hosts": [{"host": ip, "name": name, "commands": [_cmd_json(st, c) for c in cs]}
                                    for ip, name, cs in groups if cs or args.host],
                          "running": [_running_json(st, r) for r in running]}, indent=2))
        return
    shown = 0
    for ip, name, cs in groups:
        if not cs:
            continue
        print(f"{B}{ip or '(not tied to a tracked host)'}{N}" + (f" {name}" if name else "")
              + f"  {DIM}{len(cs)} command(s){N}")
        for c in cs:
            print(_trace_line(st, c))
        print()
        shown += len(cs)
    if running:
        print(f"{B}Running now{N}")
        for r in running:
            print(_running_line(st, r))
        print()
    if not shown and not running:
        info("Nothing recorded yet" + (f" for {args.host}" if args.host else "")
             + (f" with {args.tool}" if args.tool else "") + (f" by {by}" if by else "") + ".")
        return
    print(f"{DIM}  #id  time  phase  who  source  exit  command  file      output: pentrail show <id>   "
          f"again: pentrail runbook{N}")


# --- runs: what ran together, newest first (the studio's Runs view) -----------------------
# Three kinds, all read from the record: a round of yours ('pentrail round', kept in state with
# its steps and their outcomes), an assistant's round (its shots whose --why starts
# 'round <n>: ', the convention 'pentrail round' uses too), and a capture (the commands of one
# recording). Read-only; command lines and reasons are masked, as in trace.
_ROUND_WHY = re.compile(r"^round (\d+): ")

def id_spans(ids):
    """'#3, #5-#7': ids as runs of consecutive numbers."""
    ids, out, i = sorted(set(ids)), [], 0
    while i < len(ids):
        j = i
        while j + 1 < len(ids) and ids[j + 1] == ids[j] + 1:
            j += 1
        out.append(f"#{ids[i]}" + (f"-#{ids[j]}" if j > i else ""))
        i = j + 1
    return ", ".join(out)

def collect_runs(st):
    """Rounds and captures, newest first: [{kind, label, who, ts, hosts, ids, steps, cmds, stopped}]."""
    runs = []
    for r in st.get("rounds", []):
        runs.append({"kind": "round", "label": f"round {r.get('n', '?')}", "who": r.get("by") or "you",
                     "ts": r.get("ts", ""), "hosts": [r["host"]] if r.get("host") else [],
                     "ids": list(r.get("ids") or []), "steps": r.get("steps") or [], "cmds": [],
                     "stopped": bool(r.get("stopped"))})
    groups, last, seq = {}, {}, {}
    for c in sorted(st.get("commands", []), key=lambda c: c.get("id", 0)):
        who, m = _who(c), _ROUND_WHY.match(c.get("why") or "")
        if m and who != "you":
            if last.get(who) != m.group(1):     # another number came between: a new round, even
                last[who] = m.group(1)          # when a new session numbers from 1 again
                seq[who] = seq.get(who, 0) + 1
            groups.setdefault(("round", who, m.group(1), seq[who]), []).append(c)
        elif cmd_source(c) == "capture" and c.get("file"):
            groups.setdefault(("capture", who, c["file"], 0), []).append(c)
    for (kind, who, key, _), cs in groups.items():
        hosts = []
        for c in cs:
            hosts += [h for h in c.get("hosts", []) if h not in hosts]
        label = ("PeTe" if who == "pete" else who) + f" round {key}" if kind == "round" else "capture"
        runs.append({"kind": kind, "label": label, "who": who, "ts": min(c.get("ts", "") for c in cs),
                     "hosts": hosts, "ids": [c["id"] for c in cs], "steps": [], "cmds": cs, "stopped": False})
    return sorted(runs, key=lambda r: r["ts"], reverse=True)

def _run_outcome(r):
    """'3 ran, 4 by hand' for a round of yours; '2 commands, 1 failed' for the rest."""
    if r["kind"] == "round" and not r["cmds"]:
        counts = {}
        for s in r["steps"]:
            counts[s.get("outcome") or "?"] = counts.get(s.get("outcome") or "?", 0) + 1
        parts = ([] if r["ids"] else ["no command ran"]) + [f"{n} {k}" for k, n in counts.items()]
        return ", ".join(parts + (["stopped"] if r["stopped"] else []))
    bad = sum(1 for c in r["cmds"] if c.get("rc") not in (0, None))
    n = len(r["cmds"])
    return f"{n} command{'' if n == 1 else 's'}" + (f", {bad} failed" if bad else "")

def cmd_runs(args):
    """Rounds and captures, newest first: what ran together, by whom, and how it went."""
    d = require_engagement()
    st = load_state(d)
    runs = collect_runs(st)
    if not runs:
        info("Nothing ran together yet: your rounds (pentrail round), PeTe's rounds and your "
             "captures show up here. One command at a time: pentrail trace")
        return
    dot = f" {DIM}{SYM['dot']}{N} "
    for r in runs:
        hosts = (r["hosts"][0] + (f" +{len(r['hosts']) - 1}" if len(r["hosts"]) > 1 else "")) if r["hosts"] else "-"
        what = f"{C}{r['label']}{N}" + (f"{dot}{r['who']}" if r["kind"] != "round" or not r["cmds"] else "")
        print(f"  {DIM}{r['ts'][5:16]}{N}  {what}{' ' * max(1, 18 - _vlen(what))}{hosts:<15} "
              f"{id_spans(r['ids']) or '-':<14} {_run_outcome(r)}")
        if args.verbose:
            for s in r["steps"]:
                print(f"        {s.get('n', ''):>2}. {s.get('title', ''):<22} {s.get('outcome', ''):<18} "
                      f"{DIM}{mask_secrets(s.get('line', ''), st)}{N}")
            for c in r["cmds"]:
                rc = "" if c.get("rc") is None else f"rc {c['rc']}"
                why = _ROUND_WHY.sub("", c.get("why") or "")
                print(f"        {C}#{c['id']:<4}{N}{rc:<7}{mask_secrets(c.get('cmd') or '', st, c.get('prog'))}"
                      + (f"  {DIM}why: {mask_secrets(why, st)}{N}" if why else ""))
    sep = f"  {SYM['dot']}  "
    print(f"\n  {DIM}" + sep.join(("newest first", "-v each step", "again: pentrail runbook --ids <ids>",
                                    "output: pentrail show <id>")) + N)

# ----------------------------------------------------------------------------- graph: the record as a graph
# The recorded facts already form a graph: a project holds hosts, a host exposes services and
# web paths, commands run against hosts, leads point at findings, credentials authenticate to
# hosts, and 'pivot' moves between them. 'pentrail graph' writes that out in a standard format
# (JSON, GraphML or Cypher) so it opens in Neo4j, a BloodHound-style viewer or Gephi, without
# pentrail depending on any database. The node/edge vocabulary follows the common knowledge-
# graph convention (Host, Service, Finding, ...; HOSTS, EXPOSES, HAS_VULN, LEADS_TO, PIVOTS_TO)
# so a graph-trained eye reads it. Read-only; secrets are masked, like trace and --json.
GRAPH_NODE_KINDS = ("Project", "Host", "Service", "URL", "Entrypoint", "Finding", "Credential",
                    "Command", "Technique", "Objective")
GRAPH_EDGE_KINDS = ("CONTAINS", "EXPOSES", "HOSTS", "RUNS", "HAS_VULN", "LEADS_TO",
                    "DERIVED_FROM", "AUTHENTICATES_TO", "PIVOTS_TO", "USES_TECHNIQUE", "TARGETS")

def _g_cypher_str(v):
    """v as a single-quoted Cypher string literal, dangerous characters escaped."""
    return "'" + (str(v).replace("\\", "\\\\").replace("'", "\\'")
                  .replace("\n", "\\n").replace("\r", "")) + "'"

def _g_cypher_val(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    return _g_cypher_str(v)

def _g_xml(v):
    s = str(v)
    for a, b in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ('"', "&quot;")):
        s = s.replace(a, b)
    return s

def build_graph(d, st):
    """(nodes, edges) from the record. Node: {id, kind, label, props}. Edge: {src, dst, kind}.
    Secrets are masked; this only reads. The same graph the GUI 'Explore' web renders."""
    nodes, edges, seen = [], [], set()
    m = lambda v: mask_secrets(v, st) if isinstance(v, str) else v   # every label, prop and id is masked

    def node(nid, knd, lbl, **props):
        nid = m(nid)
        if nid not in seen:
            seen.add(nid)
            nodes.append({"id": nid, "kind": knd, "label": m(lbl) or nid,
                          "props": {k: m(v) for k, v in props.items() if v not in (None, "", [])}})
        return nid

    def edge(src, dst, kind):
        src, dst = m(src), m(dst)
        if src in seen and dst in seen:
            edges.append({"src": src, "dst": dst, "kind": kind})

    root = node("project", "Project", d.name, phase=st.get("phase", ""), target=st.get("target", ""))
    for h in st.get("hosts", []):
        hid = node("host:" + h["ip"], "Host", h["ip"], name=h.get("name", ""),
                   os=h.get("os", ""), owned=bool(h.get("owned")))
        edge(root, hid, "CONTAINS")
        for p in h.get("ports", []):
            proto = p.get("proto", "tcp")
            sid = node("svc:%s:%s/%s" % (h["ip"], p["port"], proto), "Service",
                       ("%s/%s %s" % (p["port"], proto, p.get("service", ""))).strip(),
                       version=p.get("version", ""), state=p.get("state", ""))
            edge(hid, sid, "EXPOSES")
    for w in st.get("web", []):
        if w.get("url"):
            uid = node("url:" + w["url"], "URL", w["url"], status=w.get("status", ""))
            edge("host:" + w["host"] if w.get("host") else root, uid, "HOSTS")
    cmd_node = {}
    for c in st.get("commands", []):
        prog = c.get("prog") or (c.get("cmd") or "").split(" ")[0]
        cid = node("cmd:%s" % c["id"], "Command", mask_secrets(prog, st, c.get("prog")) or ("#%s" % c["id"]),
                   cmd=mask_secrets(c.get("cmd", ""), st, c.get("prog")), who=_who(c),
                   why=mask_secrets(c.get("why", ""), st), rc=c.get("rc"), ts=c.get("ts", ""))
        cmd_node[c["id"]] = cid
        for ip in (c.get("hosts") or []):
            edge(cid, "host:" + ip, "RUNS")
        for t in (c.get("techniques") or []):
            tnode = node("technique:" + t, "Technique", attack_label(t), tactic=attack_tactic(t))
            edge(cid, tnode, "USES_TECHNIQUE")
    for v in st.get("vectors", []):
        vid = node("lead:%s" % v["id"], "Entrypoint", v.get("desc") or ("lead %s" % v["id"]),
                   type=v.get("type", "misc"), status=v.get("status", ""))
        if v.get("host"):
            edge("host:" + v["host"], vid, "HAS_VULN")
        if v.get("by") in cmd_node:
            edge(vid, cmd_node[v["by"]], "DERIVED_FROM")
    for x in list_findings(d):
        fid = node("finding:" + x["id"], "Finding", "%s %s" % (x["id"], x["title"]),
                   severity=x["sev"], status=x.get("status", ""), asset=x.get("asset", ""))
        if x.get("asset"):
            edge("host:" + x["asset"], fid, "HAS_VULN")
        for v in st.get("vectors", []):
            if (v.get("finding") or "").upper() == x["id"].upper():
                edge("lead:%s" % v["id"], fid, "LEADS_TO")
    for i, c in enumerate(_norm_creds(st), 1):          # older projects hold string-form creds
        cid = node("cred:%d" % i, "Credential", mask_secrets(cred_str(c), st),
                   kind=c.get("kind", ""), user=c.get("user", ""))
        if c.get("host"):
            edge(cid, "host:" + c["host"], "AUTHENTICATES_TO")
    for o in st.get("objectives", []):
        oid = node("objective:%d" % o["id"], "Objective", o.get("text") or ("O%d" % o["id"]),
                   status=o.get("status", ""), blocker=o.get("blocker", ""), evidence=o.get("evidence", ""))
        edge(root, oid, "CONTAINS")
        if o.get("host"):
            edge(oid, "host:" + o["host"], "TARGETS")
    for line in _read(d / "logbook.md").splitlines():
        pv = re.search(r"`pivot\s*`\s+(\S+)\s*->\s*(\S+)", line)   # log_event pads the kind: `pivot   `
        if pv:
            edge("host:" + pv.group(1), "host:" + pv.group(2), "PIVOTS_TO")
    return nodes, edges

def _graph_json(nodes, edges):
    return json.dumps({"nodes": nodes, "edges": edges}, indent=2)

def _graph_cypher(nodes, edges):
    L = ["// pentrail graph export - load into Neo4j, e.g.  cypher-shell -u neo4j -p <pw> < graph.cypher", ""]
    for n in nodes:
        props = dict(n["props"], id=n["id"], label=n["label"])
        body = ", ".join("%s: %s" % (k, _g_cypher_val(v)) for k, v in props.items())
        L.append("MERGE (n:%s {id: %s}) SET n += {%s};" % (n["kind"], _g_cypher_str(n["id"]), body))
    L.append("")
    for e in edges:
        L.append("MATCH (a {id: %s}), (b {id: %s}) MERGE (a)-[:%s]->(b);"
                 % (_g_cypher_str(e["src"]), _g_cypher_str(e["dst"]), e["kind"]))
    return "\n".join(L) + "\n"

def _graph_graphml(nodes, edges):
    L = ['<?xml version="1.0" encoding="UTF-8"?>',
         '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
         '  <key id="kind" for="node" attr.name="kind" attr.type="string"/>',
         '  <key id="label" for="node" attr.name="label" attr.type="string"/>',
         '  <key id="ekind" for="edge" attr.name="kind" attr.type="string"/>',
         '  <graph edgedefault="directed">']
    for n in nodes:
        L.append('    <node id="%s"><data key="kind">%s</data><data key="label">%s</data></node>'
                 % (_g_xml(n["id"]), _g_xml(n["kind"]), _g_xml(n["label"])))
    for i, e in enumerate(edges):
        L.append('    <edge id="e%d" source="%s" target="%s"><data key="ekind">%s</data></edge>'
                 % (i, _g_xml(e["src"]), _g_xml(e["dst"]), _g_xml(e["kind"])))
    L += ['  </graph>', '</graphml>']
    return "\n".join(L) + "\n"

def _export_blocked(d, out, by):
    """Why an export may not be written to out, or None. Never over the project's record, its
    scope, PeTe's own settings or the secret store (state.json, logbook.md, CLAUDE.md, 0-scope/,
    .claude/, loot/, .browser/ or another dot-file at the top), followed through links; and an
    assistant writes only inside the project folder."""
    root = os.path.realpath(str(d))
    rel = os.path.relpath(os.path.realpath(str(out)), root).replace(os.sep, "/")
    if rel == ".." or rel.startswith("../") or os.path.isabs(rel):
        return "an assistant writes exports only inside the project folder" if by else None
    top = rel.split("/")[0]
    if rel in ("state.json", "logbook.md", "CLAUDE.md") or top in ("0-scope", "loot") or top.startswith("."):
        return f"{rel} is part of the record, the scope, PeTe's settings or the secret store"
    return None

def cmd_graph(args):
    """Export the recorded facts as a graph - a project's hosts, services, web paths, leads,
    findings, credentials and the pivots between hosts - in JSON, GraphML or Cypher, so it
    opens in Neo4j, a BloodHound-style viewer or Gephi. Read-only; credentials are masked."""
    d = require_engagement()
    st = load_state(d)
    nodes, edges = build_graph(d, st)
    fmt = (getattr(args, "format", None) or "json").lower()
    text = {"json": _graph_json, "graphml": _graph_graphml, "cypher": _graph_cypher}[fmt](nodes, edges)
    if args.output:
        out = Path(os.path.expanduser(args.output))
        by = actor()
        why = _export_blocked(d, out, by)
        if why:
            log_event("scope", f"blocked: graph -o {out}  [{why}]", d, by)
            if by:
                err(f"BLOCKED: {why}, and this runs as {by}. Not written.")
                sys.exit(3)
            die(f"Not written: {why}. Choose another file.")
        _atomic_write(out, text)
        log_event("graph", "exported %d node(s), %d edge(s) as %s" % (len(nodes), len(edges), fmt), d)
        ok("Graph: %d nodes, %d edges, %s -> %s" % (len(nodes), len(edges), fmt, out))
    else:
        print(text)

def cmd_techniques(args):
    """MITRE ATT&CK coverage: the techniques tagged on shots, grouped by tactic, with the
    commands that exercised each. Read-only; tag a step with 'shot -T <id>'."""
    d = require_engagement()
    st = load_state(d)
    cov = technique_coverage(st)
    if getattr(args, "json", False):
        out = [{"technique": t, "tactic": ta, "name": (_attack_info(t) or (None, ""))[1], "commands": ids}
               for ta, techs in cov for t, ids in techs]
        print(json.dumps(out, indent=2))
        return
    if not cov:
        info("No ATT&CK techniques tagged yet. Tag a step: pentrail shot -T T1046 -- <cmd>")
        return
    total = sum(len(techs) for _, techs in cov)
    print(f"{B}{total} ATT&CK technique(s) exercised{N}")
    for ta, techs in cov:
        print(f"\n{C}{ta}{N}")
        for t, ids in techs:
            info_ = _attack_info(t)
            name = info_[1] if info_ else ""
            print(f"  {t:<11} {name}  {DIM}{', '.join('#' + str(i) for i in ids)}{N}")

# ----------------------------------------------------------------------------- gate: open a PeTe rule
# 'pentrail gate <rule> <off|ask|allow>' sets a PeTe rule in scope.md's rules block, so the
# tester can deliberately opt a project into gated work (exploitation, credentialed enum,
# vuln scripts, a login browser, sudo). off = deny. Brute force, spraying, DoS, mitm and
# cracking stay deny: the command refuses to raise them. It is the tester's switch - PeTe can
# never run it (it is in _GUARD_CMDS and the settings.json deny list), so PeTe cannot widen
# its own reach; once a gate is open PeTe still asks (or takes one 'go') per command, in scope,
# through 'pentrail shot', and every step is recorded.

GATE_RAISABLE = ("exploitation", "credentialed_enum", "vuln_scripts", "browser_login", "root_commands")
GATE_REFUSED = ("brute_force", "password_spraying", "dos", "mitm", "cracking")
GATE_VALUES = {"off": "deny", "ask": "ask", "allow": "allow"}

def set_pete_rule(d, rule, value):
    """Set a PeTe rule to value in scope.md's rules block, writing the default block first if
    it is not there. The caller holds the project lock. Returns True when the rule changed."""
    f = d / SCOPE_DOC
    text = _read(f)
    if not RULES_RE.search(text):
        text = (text.rstrip() + "\n\n" if text.strip() else "") + RULES_BLOCK
    changed = [False]
    def repl(m):
        new, n = re.subn(r"(?m)^(- %s:\s*)\S+" % re.escape(rule), r"\g<1>" + value, m.group(0))
        if not n:                       # a block from an older pentrail lacks this rule: add its line
            dflt = re.search(r"(?m)^- %s:\s*\S+.*$" % re.escape(rule), RULES_BLOCK)
            if dflt:
                line = re.sub(r"^(- %s:\s*)\S+" % re.escape(rule), r"\g<1>" + value, dflt.group(0))
                new = new.replace("<!-- pentrail:end rules -->", line + "\n<!-- pentrail:end rules -->", 1)
                n = 1
        changed[0] = bool(n)
        return new
    text = RULES_RE.sub(repl, text, count=1)
    if changed[0]:
        f.write_text(text)
    return changed[0]

def cmd_gate(args):
    """Open or close a PeTe rule gate (the tester's switch): pentrail gate <rule> <off|ask|allow>.
    off means deny. Only the escalation rules can be raised; brute force, spraying, DoS, mitm and
    cracking stay deny."""
    d = require_engagement()
    by = actor()
    if by:                              # the hook stops PeTe first; this stops a script or a wrapped shot
        log_event("scope", f"blocked: gate {args.rule} {args.value}  [the tester's switch, as {by}]", d, by)
        err(f"BLOCKED: gate is the tester's switch, and this runs as {by}. PeTe never widens its own reach.")
        sys.exit(3)
    rule, choice = args.rule, args.value
    val = GATE_VALUES.get(choice)
    if val is None:
        die("the value must be off, ask or allow (off = deny).")
    if rule in GATE_REFUSED:
        die(f"{rule} stays deny: PeTe never runs brute force, spraying, DoS, mitm or cracking, "
            f"gate or no gate. A tester who really wants it edits {SCOPE_DOC} by hand.")
    if rule not in GATE_RAISABLE:
        die(f"unknown rule {rule!r}. Gateable rules: {', '.join(GATE_RAISABLE)}.")
    with locked(d):
        set_pete_rule(d, rule, val)
    if (pete_rules(d) or {}).get(rule) != val:
        die(f"could not set {rule} in {SCOPE_DOC}.")
    log_event("gate", f"{rule} -> {val}", d)
    ok(f"PeTe rule {rule} is now {val}  ({SCOPE_DOC})")
    if val != "deny":
        warn(f"PeTe may now propose {rule} steps; each one still takes your go and is recorded.")

# ----------------------------------------------------------------------------- panic: the kill switch
# 'pentrail panic' stops everything and locks the project down: it signals the pentrail
# commands still in flight, brings the VPN down to cut the route to the lab, and sets a halt
# flag. While halted, the scope gate blocks every target command (shot and capture) and the
# guardrail denies every command and fetch PeTe makes - both fail closed - until the tester
# runs 'pentrail panic --clear'. It is the tester's switch: PeTe can neither set nor clear it.
@with_lock
def cmd_panic(args):
    """Kill switch: stop everything and lock pentrail down until you clear it. Signals the
    commands in flight, brings the VPN down, and makes every target command and all of PeTe
    fail closed. 'panic --clear' lifts the halt."""
    import signal
    d = require_engagement()
    by = actor()
    clear = getattr(args, "clear", False)
    if by:                              # the hook stops PeTe first; this stops a script or a wrapped shot
        log_event("scope", f"blocked: panic{' --clear' if clear else ''}  [the tester's switch, as {by}]", d, by)
        err(f"BLOCKED: the kill switch is the tester's, and this runs as {by}. Tell the tester instead.")
        sys.exit(3)
    if clear:
        with locked(d):
            st = load_state(d)
            if not st.get("halted"):
                info("pentrail is not halted; nothing to clear.")
                return
            st["halted"] = None
            save_state(d, st)
        log_event("panic", "cleared: pentrail resumed", d)
        ok("Halt cleared. Target commands and PeTe can run again.")
        return
    reason = " ".join(getattr(args, "reason", None) or []).strip()
    # the halt goes on first: from here on the scope gate and the guardrail refuse everything,
    # even if stopping the commands or the VPN below hangs at a sudo prompt or is interrupted
    with locked(d):
        st = load_state(d)
        st["halted"] = {"at": _now(), "by": "you", "reason": reason}
        save_state(d, st)
    log_event("panic", "HALT" + (f": {reason}" if reason else ""), d)
    stopped = []
    for r in running_now(d):
        pid = r.get("pid")
        if pid and pid != os.getpid():
            try:
                os.kill(pid, signal.SIGTERM)
                stopped.append(r.get("prog") or ("pid " + str(pid)))
            except OSError:
                pass
    vpn_was = vpn_running()
    if vpn_was:
        try:
            vpn_down()
        except Exception:
            warn("Could not bring the VPN down - do it yourself: pentrail down")
    log_event("panic", f"stopped {len(stopped)} in-flight command(s)" + (", VPN down" if vpn_was else ""), d)
    warn("PANIC - pentrail is halted.")
    print("  stopped %d in-flight command(s)%s" % (len(stopped), (": " + ", ".join(stopped)) if stopped else ""))
    print("  VPN brought down" if vpn_was else "  no pentrail VPN was up")
    print(f"  {R}every target command and all of PeTe now refuse until you clear it{N}")
    print(f"{DIM}  check any foreground tool has really stopped; resume with: pentrail panic --clear{N}")

# A runbook: the recorded commands, oldest first, as a script that runs each again through
# 'pentrail shot', so the scope guard (and for an assistant, the PeTe rules) checks it again
# and the rerun is recorded as new evidence. For a retest after a fix, a second tester, or
# to see exactly what PeTe did. Credentials stay masked. Steps that need one, open an
# interactive session, or whose command line came from a file or a guess are commented out.
_SHELL_SYNTAX = re.compile(r"[|&;<>`]|\$\(")
INTERACTIVE = frozenset("ssh telnet ftp sftp nc ncat netcat socat evil-winrm xfreerdp xfreerdp3 rdesktop "
                        "vncviewer mysql psql sqlcmd mssqlclient impacket-mssqlclient msfconsole rlwrap "
                        "vim vi nano less more man tmux screen".split())

def runbook_commands(st, host=None, tool=None, by=None, phase=None, ids=None):
    """The recorded commands that match, oldest first, each once."""
    seen, out = set(), []
    for _, _, cs in trace_groups(st, host, tool, by):
        for c in cs:
            if c["id"] not in seen and (not phase or c.get("phase") == phase) and (not ids or c["id"] in ids):
                seen.add(c["id"])
                out.append(c)
    return sorted(out, key=lambda c: (c["ts"], c["id"]))

def runbook_text(d, st, cmds, title=""):
    q = shlex.quote
    L = ["#!/bin/sh", f"# pentrail runbook - {d.name}" + (f" ({title})" if title else ""),
         f"# Made {_now()} by pentrail {VERSION} from {len(cmds)} recorded command(s).",
         "#", "# Every step runs again through 'pentrail shot': the scope guard checks it again, and the",
         "# rerun is recorded as new evidence with its own id. Read each step before you run this.",
         "# Commented out, for you to check and uncomment: steps that need a credential (masked",
         "# as [secret]), interactive sessions, and command lines read from files.",
         "# Steps run in the project folder. A step that fails does not stop the others.",
         "set -u", f"cd {q(str(d))} || exit 1", f"export PENTRAIL_PROJECT={q(str(d))}", ""]
    skipped = 0
    for k, c in enumerate(cmds, 1):
        cmd = mask_secrets(c.get("cmd") or "", st, c.get("prog"))
        if not cmd or cmd.startswith("(file)"):
            skipped += 1
            continue
        why = mask_secrets(c.get("why", ""), st)
        rule = pete_rule_for(cmd)[0]
        head = (f"# {k}. #{c['id']}  {c['ts'][:16]}  {c.get('phase', '')}  by {_who(c)}  {cmd_source(c)}"
                + ("" if c.get("rc") is None else f"  exit {c['rc']}") + (f"  [PeTe rule: {rule}]" if rule else ""))
        L.append(head)
        if why:
            L.append(f"#    why: {why}")
        label = re.sub(r"[^A-Za-z0-9._-]", "-", f"rerun-{c['id']}")
        reason = f"rerun of #{c['id']}" + (f": {why}" if why else "")
        w = _words(cmd)
        wrapped = len(w) == 3 and os.path.basename(w[0]) in ("sh", "bash", "zsh") and w[1] == "-c"
        run = (f"pentrail shot -q -l {label} --why {q(reason[:200])} -- "
               + (f"sh -c {q(cmd)}" if _SHELL_SYNTAX.search(cmd) and not wrapped else cmd))
        if c.get("prog") == "browser":                    # a login by hand: pentrail browser, not shot
            L += ["#    a browser session to log in by hand: run it yourself",
                  f"# pentrail browser {q(cmd.split(' ', 1)[-1])} --why {q(reason[:200])}"]
        elif "[secret]" in cmd:
            L += ["#    needs a credential (masked): fill it in, then uncomment", "# " + run]
        elif (c.get("prog") or prog_of(cmd)) in INTERACTIVE:
            L += ["#    an interactive session: run it by hand, in a capture", "# " + run]
        elif cmd_source(c) == "ingest" or c.get("unverified"):
            # its command line was read from a file, or guessed from a prompt line in a
            # recording without markers: text a target could have written. Never run blind.
            L += ["#    read from " + ("a saved file" if cmd_source(c) == "ingest" else "a recording without markers")
                  + ": check the command, then uncomment", "# " + run]
        else:
            L.append(run)
        L.append("")
    if skipped:
        L.append(f"# {skipped} ingested file(s) left out: they carry no command line to run again.")
    return "\n".join(L).rstrip("\n") + "\n"

def cmd_runbook(args):
    """What ran (filtered like trace), as a script that runs it again through pentrail shot."""
    d = require_engagement()
    st = load_state(d)
    ids = None
    if args.ids:
        try:
            ids = {int(x.strip().lstrip("#")) for x in args.ids.split(",") if x.strip()}
        except ValueError:
            die("--ids takes command ids: --ids 3,7,12 (see pentrail trace)")
    cmds = runbook_commands(st, args.host, args.tool, args.by, args.phase, ids)
    if not cmds:
        die("Nothing recorded that matches" + (f" for {args.host}" if args.host else "")
            + (f" by {args.by}" if args.by else "") + ": see pentrail trace")
    title = ", ".join(x for x in (args.host and f"host {args.host}", args.tool and f"tool {args.tool}",
                                  args.by and f"by {args.by}", args.phase and f"phase {args.phase}",
                                  args.ids and f"ids {args.ids}") if x)
    text = runbook_text(d, st, cmds, title)
    if not args.output:
        print(text, end="")
        return
    out = Path(args.output).expanduser()
    if not out.is_absolute():
        out = Path.cwd() / out
    out.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(out, text)
    os.chmod(out, 0o700)
    ok(f"Runbook: {out}  {DIM}({len(cmds)} step(s); read it, then: sh {shlex.quote(str(out))}){N}")
    log_event("runbook", f"{len(cmds)} step(s)" + (f" ({title})" if title else "") + f" -> {out}", d)

def _find_in_recording(d, st, c, lines):
    """For commands recorded before 1.4 (no line numbers): the k-th line that shows
    the command, up to the next prompt."""
    clean = [clean_terminal(strip_markers(l)) for l in lines]
    cmd = c.get("cmd") or ""
    needles = [cmd] + [cmd.replace(v, "$" + k) for k, v in project_env(d).items() if v and v in cmd]
    k = sum(1 for x in st["commands"] if x.get("file") == c.get("file") and x.get("cmd") == cmd and x["id"] < c["id"])
    for nd in needles:
        hits = [i for i, l in enumerate(clean) if nd and nd in l]
        if hits:
            i = hits[min(k, len(hits) - 1)]
            j = next((x for x in range(i + 1, len(clean))
                      if _PROMPT.match(clean[x]) or clean[x].startswith("┌──")), len(clean))
            return lines[i:j]
    return None

def show_lines(d, st, c):
    """(file, lines): a recorded command's output as it is in its file, starting at its
    command line. lines is None when the command cannot be found in a recording."""
    f = d / c["file"] if c.get("file") else None
    if f and f.suffix in (".png", ".svg") and f.with_suffix(".txt").is_file():
        f = f.with_suffix(".txt")                       # the text kept next to the screenshot
    if f and f.suffix == ".xml" and f.with_suffix(".nmap").is_file():
        f = f.with_suffix(".nmap")                      # nmap -oA: the normal output reads better
    if not f or not f.is_file():
        return f, None
    raw = f.read_bytes().decode("utf-8", "replace")
    if f.suffix == ".xml" and "<nmaprun" in raw:
        raw = _nmap_xml_as_text(raw)
    lines = raw.split("\n")                             # not splitlines(): recordings keep their \r
    if cmd_source(c) == "capture":
        if c.get("lines"):
            a, b = c["lines"]
            return f, lines[a:b + 1]
        return f, _find_in_recording(d, st, c, lines)
    cmd = c.get("cmd") or ""
    first = clean_terminal(strip_markers(lines[0])).strip() if lines else ""
    if cmd and not cmd.startswith("(file)") and not first.startswith(("$ ", "# Nmap")):
        lines = [f"$ {cmd}"] + lines                    # a tool's own output file: say what made it
    return f, lines

def cmd_show(args):
    """The recorded output of one command, ANSI stripped, from its command line on."""
    d = require_engagement()
    st = load_state(d)
    try:
        cid = int(str(args.id).lstrip("#"))
    except ValueError:
        die("Usage: pentrail show <command id> [-n lines]   (ids: pentrail trace)")
    c = cmd_by_id(st, cid)
    if not c:
        die(f"No command #{cid} (see 'pentrail trace')")
    f, lines = show_lines(d, st, c)
    if lines is None and (not f or not f.is_file()):
        die(f"No output for #{cid}: its file ({c.get('file') or 'none'}) is not on disk")
    if lines is None:
        die(f"Could not find #{cid} in {rel(d, f)} (recorded before pentrail 1.4); open the file itself")
    out = redact_text(clean_terminal(strip_markers("\n".join(lines))))[0]
    if actor():                                         # an assistant reads it: no stored credential
        out = mask_secrets(out, st, c.get("prog"))
    out = out.rstrip("\n").split("\n")
    n = 200 if args.n is None else args.n
    print("\n".join(out[:n] if n > 0 else out))
    if 0 < n < len(out):
        print(f"{DIM}... {len(out) - n} more line(s): pentrail show {cid} -n 0{N}")

def host_json(st, h):
    """One host for 'hosts --json': ports, names, web paths, leads and notes; free
    text masked (no credentials)."""
    keys = _keys(h)
    return {"ip": h["ip"], "name": h.get("name", ""), "os": h.get("os", ""), "owned": h["owned"],
            "active_box": h["ip"] == st.get("target"),
            "names": sorted(set(h.get("aliases", [])) | {n["name"] for n in st["names"] if n.get("ip") == h["ip"]}),
            "ports": [{"port": p["port"], "proto": p["proto"], "service": p["service"],
                       "version": p.get("version", ""), "by": p.get("by")}
                      for p in sorted(h["ports"], key=lambda p: (p["proto"], p["port"]))],
            "web": [{"url": mask_secrets(w["url"], st), "status": w.get("status"),
                     "note": mask_secrets(w.get("note", ""), st), "by": w.get("by")}
                    for w in st["web"] if w["host"] in keys],
            "leads": [{"id": v["id"], "type": v.get("type", "misc"), "status": v["status"],
                       "desc": mask_secrets(v["desc"], st), "finding": v.get("finding"), "by": v.get("by")}
                      for v in st["vectors"] if v.get("host") in keys],
            "notes": [{"id": n["id"], "phase": n.get("phase", ""), "ts": n["ts"], "text": mask_secrets(n["text"], st)}
                      for n in st["notes"] if n.get("host") == h["ip"]]}

# ----------------------------------------------------------------------------- AI layer (Claude Code)
# PeTe, pentrail's AI layer (ai/claude/ in the repo), runs in Claude Code. Claude Code
# calls 'pentrail ai hook sessionstart' when a session starts (the brief below becomes
# PeTe's context) and 'pentrail ai hook pretooluse' before every Bash or WebFetch call
# PeTe makes (the guardrail). Without the AI layer none of this runs: pentrail works the
# same on its own.

def _project_at(path):
    """The pentrail project folder that holds 'path' (or is it), if any."""
    try:
        p = Path(path).resolve()
    except (OSError, RuntimeError, TypeError, ValueError):
        return None
    for q in (p, *p.parents):
        if (q / "state.json").is_file() and (q / SCOPE_DOC).is_file():
            return q
    return None

def ai_project(cwd=None, fallback=True):
    """The project an AI session works in: $PENTRAIL_PROJECT, else the project that holds
    the session's folder ($CLAUDE_PROJECT_DIR, the hook's cwd), else (for you at a
    terminal, not for the hook) the active project."""
    if os.environ.get("PENTRAIL_PROJECT"):
        return current_dir()
    for p in (os.environ.get("CLAUDE_PROJECT_DIR"), cwd or os.getcwd()):
        d = _project_at(p) if p else None
        if d:
            return d
    return current_dir() if fallback else None

RULE_DEFAULTS = dict(re.findall(r"^- (\w+): (\S+)", RULES_BLOCK, re.M))

def pete_rules(d):
    """{rule: value} from the PeTe rules in scope.md; None when the block is not there."""
    m = RULES_RE.search(_read(d / SCOPE_DOC))
    return dict(re.findall(r"^- (\w+):\s*(\S+)", m.group(0), re.M)) if m else None

def _brief_log(line, st):
    """A logbook line for the brief: shorter, and never a credential or a flag value."""
    m = re.match(r"- \d{4}-(\d\d-\d\d \d\d:\d\d):\d\d\s+`(\w+)\s*` (.*)$", line)
    if not m:
        return mask_secrets(line, st)
    when, kind, text = m.groups()
    if kind in ("cred", "creds"):
        text = "a credential was recorded (pentrail creds)"
    elif kind == "flag":
        text = re.sub(r":.*", ": [hidden]", text)
    return f"- {when} {kind}: {mask_secrets(text, st)}"

def ai_brief(d, st):
    """The session brief: what PeTe needs to start, as short factual Markdown (under 60
    lines). Project, scope, rules, hosts with the plan, what runs, open leads, findings,
    and the last logbook lines. Never credentials."""
    sc = Scope(d, st)
    L = [f"# pentrail session brief: {d.name}", "",
         f"- Project folder: {d} (pentrail {VERSION}). Phase: {st.get('phase') or 'enum'}. "
         f"Active box: {st.get('target') or 'none'}."]
    if sc.defined:
        L.append(f"- Scope: {sc.summary(6)}. Guard: {guard_mode()}. "
                 f"Conflicts: {len(scope_conflicts(sc)[0]) or 'none'}.")
    else:
        L.append("- Scope: not set. pentrail blocks nothing until the tester sets it (pentrail scope add).")
    rules = pete_rules(d)
    if rules:
        by = {}
        for k, v in rules.items():
            by.setdefault(v if v in ("allow", "ask", "deny") else "other", []).append(k)
        L.append("- PeTe rules: " + "; ".join(f"{v} {', '.join(by[v])}" for v in ("allow", "ask", "deny") if v in by)
                 + "".join(f"; {k} {rules[k]}" for k in by.get("other", [])) + ".")
    else:
        L.append("- PeTe rules: not in scope.md; the defaults apply (brute force, password spraying, "
                 "exploitation and denial of service deny; vulnerability scripts, credentialed "
                 "enumeration and sudo ask).")
    expl = dict(RULE_DEFAULTS, **(rules or {})).get("exploitation", "deny")
    if expl == "deny":
        L.append("- Exploitation: deny. Stop at the finding; the tester decides whether to exploit it "
                 "(they can open the gate with pentrail gate exploitation ask).")
    else:
        L.append(f"- Exploitation: {expl}. The tester opened the gate - you may propose exploits (run a "
                 "known exploit, confirm a web finding), each through pentrail shot, in scope, recorded, "
                 + ("asking every time" if expl == "ask" else "after one go per round")
                 + ". Never brute force, spraying, DoS, mitm; surface hashes instead of cracking.")
    roe = re.search(r"^## Rules of engagement\n(.*?)(?=^## |\Z)", RULES_RE.sub("", _read(d / SCOPE_DOC)) + "\n",
                    re.S | re.M)
    filled = []
    for l in (roe.group(1).splitlines() if roe else []):
        m = re.match(r"-\s*([^:]+):[ \t]*(\S.*)$", l)
        if m:
            key, val = m.group(1).strip(), m.group(2).strip()
            if re.search(r"account|credential|password|secret|token", key, re.I):
                val = "(see 0-scope/scope.md)"
            filled.append(f"{key}: {mask_secrets(val, st)}")
    if filled:
        L.append("- Rules of engagement: " + "; ".join(filled) + ".")
    L.append(f"- Auto-shot: {CFG.get('auto_shot', 'off')}.")
    L += ["", f"## Hosts ({len(st['hosts'])})"]
    for h in st["hosts"][:8]:
        cmds = _host_cmds(st, h["ip"])
        steps = enum_steps(st, h)
        ctodo = [cid for cid, _, _, done, _ in coverage(st, h, cmds) if not done]
        L.append(f"- {h['ip']}" + (f" ({h['name']})" if h.get("name") else "") + (f", {h['os']}" if h.get("os") else "")
                 + (", owned" if h["owned"] else "") + f": {_ports_short(h, 10) or 'no open ports known'}. "
                 f"Plan: {sum(1 for _, dn in steps if not dn)} of {len(steps)} per-port steps to do; "
                 f"coverage to do: {', '.join(ctodo) or 'none'}.")
    if len(st["hosts"]) > 8:
        L.append(f"- {len(st['hosts']) - 8} more: pentrail hosts --json")
    if not st["hosts"]:
        L.append("- none yet")
    running = running_now(d)
    if running:
        L += ["", "## Running now"] + [
            f"- {mask_secrets(r.get('cmd', ''), st, r.get('prog'))} ({_who(r)}, {r.get('source', '')}"
            + (f" {r['label']}" if r.get("label") else "") + f", since {r.get('since', '')[11:16]})"
            for r in running[:4]]
    openv = sorted((v for v in st["vectors"] if v["status"] in ("open", "working")),
                   key=lambda v: (STATUS_ORDER.get(v["status"], 1), v["id"]))
    L += ["", f"## Open leads ({len(openv)})"] + [
        f"- #{v['id']} [{v.get('type', 'misc')}] {mask_secrets(v['desc'], st)} ({v['status']}"
        + (f", {v['host']}" if v.get("host") else "") + ")" for v in openv[:8]]
    if len(openv) > 8:
        L.append(f"- {len(openv) - 8} more: pentrail vectors")
    if not openv:
        L.append("- none")
    fs = list_findings(d)
    L += ["", f"## Findings ({len(fs)})"] + ([f"- {x['id']} {x['sev']}: {mask_secrets(x['title'], st)}"
                                              for x in fs[:6]] or ["- none"])
    log = [l for l in _read(d / "logbook.md").splitlines() if l.startswith("- ")][-10:]
    L += ["", "## Last logbook lines"] + ([_brief_log(l, st) for l in log] or ["- none"])
    L += ["", "Plan per host: pentrail next <host> --json. What ran: pentrail trace -H <host>. "
              "Output of a command: pentrail show <id>."]
    return "\n".join(L)

# --- the guardrail hook ----------------------------------------------------------------
_OVERRIDE = re.compile(r"(?<![\w-])scope-ok(?![\w-])|PENTRAIL_SCOPE_OK")
_PROTECTED = re.compile(r"0-scope/|(?<![\w.-])(?:logbook\.md|state\.json|CLAUDE\.md)(?![\w.-])|\.claude/")
_READERS = frozenset("cat less more head tail grep egrep fgrep rg wc diff cmp jq file stat ls tree cd".split())
# where pentrail keeps credentials and tokens: an assistant reads them only masked, through
# pentrail's own commands, and uses a token through {{jwt}} in a shot
_SECRET_STORE = re.compile(r"(?<![\w.-])state\.json(?![\w.-])|(?<![\w.-])loot(?:/|(?![\w.-]))|(?<![\w-])\.browser/")

def touches_secret_store(d, words, cwd):
    """Does a command line reach project d's state.json, loot/ or browser profile: by name,
    by a path that resolves there (./loot/x, ../box1/state.json, a link), or by a glob that
    matches there (lo?t/*, sta*.json)? A URL's path is not a file, so URLs are skipped."""
    import glob
    root = os.path.realpath(str(d)) if d else ""
    files, dirs = {os.path.join(root, "state.json")}, (os.path.join(root, "loot"), os.path.join(root, ".browser"))
    for w in words:
        if "://" in w:
            continue
        if _SECRET_STORE.search(w):
            return True
        if not root:
            continue
        for cand in [w] + ([w.split("=", 1)[1]] if "=" in w else []):
            if not cand or cand.startswith("-"):
                continue
            path = cand if os.path.isabs(cand) else os.path.join(cwd or root, cand)
            for m in (glob.glob(path) if any(ch in cand for ch in "*?[") else [path]):
                r = os.path.realpath(m)
                if r in files or any(r == x or r.startswith(x + os.sep) for x in dirs):
                    return True
    if root:                             # a walk of the project, or a folder above it, reaches the store too
        for p in _recursive_roots(words, cwd or root):
            r = os.path.realpath(p)
            if r == root or root.startswith(r.rstrip(os.sep) + os.sep):
                return True
    return False

_WALKS_ALWAYS = frozenset("rg ag ack find tar zip 7z rsync".split())
_WALKS_WITH_R = {"grep": "rR", "egrep": "rR", "fgrep": "rR", "cp": "rRa", "scp": "r"}
_PATTERN_FIRST = frozenset("grep egrep fgrep rg ag ack".split())

def _recursive_roots(words, cwd):
    """The folders a command walks recursively (grep -r, rg, find, tar, cp -r, ...), or []
    when it does not walk. Without a folder named, these tools walk the current one."""
    i = 0
    while i < len(words) and (re.match(r"^\w+=", words[i]) or os.path.basename(words[i]) in ("sudo", "env", "nice", "nohup")):
        i += 1
    if i >= len(words):
        return []
    prog, args = os.path.basename(words[i]), words[i + 1:]
    short = [a[1:] for a in args if a.startswith("-") and not a.startswith("--")]
    walks = prog in _WALKS_ALWAYS or (prog in _WALKS_WITH_R and (
        any(ch in s for s in short for ch in _WALKS_WITH_R[prog])
        or any(a in ("--recursive", "--dereference-recursive", "--archive", "--directories=recurse") for a in args)))
    if not walks:
        return []
    full = lambda ps: [os.path.join(cwd, os.path.expanduser(a)) for a in ps] or [cwd]   # join keeps absolute paths
    if prog == "find":                   # find <paths...> <expression>: the paths come first
        paths = []
        for a in args:
            if a.startswith(("-", "(", "!")):
                break
            paths.append(a)
        return full(paths)
    rest = [a for a in args if not a.startswith("-")]
    if prog in _PATTERN_FIRST and rest and not any(a in ("-e", "-f", "--regexp", "--file") or a.startswith(("--regexp=", "--file="))
                                                   for a in args):
        rest = rest[1:]                  # the first plain word is the pattern
    return full(rest)
# pentrail commands that change PeTe's own guardrails (the scope, the guard, the PeTe
# rules, PeTe itself) or hand it your shell: the tester's, whatever the settings say.
_GUARD_CMDS = re.compile(r"(?:scope\s+(?:add|in|out|exclude|guard)|config\s+(?:scope_guard|scope_allow|pete_rules)"
                         r"|(?:ai|pete)\s+(?:install|update|remove)|capture|redact|setup|update|upgrade|uninstall|panic|gate)(?:\s|$)")

def split_cmdline(cmd):
    """A command line split into its commands at |, ||, &&, ; and & (and newlines), but
    not inside quotes, and not at redirects such as 2>&1 or &>file."""
    parts, cur, q, i = [], [], None, 0
    while i < len(cmd):
        ch = cmd[i]
        if q:
            cur.append(ch)
            if ch == q:
                q = None
            elif ch == "\\" and q == '"' and i + 1 < len(cmd):
                cur.append(cmd[i + 1]); i += 1
        elif ch in "'\"":
            q = ch; cur.append(ch)
        elif ch == "\\" and i + 1 < len(cmd):
            cur += [ch, cmd[i + 1]]; i += 1
        elif ch in "|;&\n" and not (ch == "&" and ((i and cmd[i - 1] in "<>") or cmd[i + 1:i + 2] == ">")):
            parts.append("".join(cur)); cur = []
            if ch in "|&" and cmd[i + 1:i + 2] == ch:
                i += 1                                   # || and &&
        else:
            cur.append(ch)
        i += 1
    parts.append("".join(cur))
    return [x.strip() for x in parts if x.strip()]

# Tools the PeTe rules name, so the hook can hold PeTe to them: a 'deny' rule blocks the
# command (in a 'pentrail shot' too), 'ask' puts it to you, 'allow' lets it through.
RULE_TOOLS = {
    "brute_force": {"hydra", "medusa", "ncrack", "patator", "crowbar", "legba"},
    "password_spraying": {"kerbrute", "sprayhound"},
    "mitm": {"responder", "mitm6", "bettercap", "ettercap", "arpspoof", "dnsspoof", "sslstrip", "pcredz"}
            | {p + "ntlmrelayx" for p in ("", "impacket-")},
    "cracking": {"hashcat", "john", "aircrack-ng"},
    "exploitation": {"msfconsole", "msfvenom", "sqlmap", "commix",
                     "evil-winrm", "xfreerdp", "xfreerdp3", "rdesktop", "pth-winexe"}
                    | {p + n for p in ("", "impacket-") for n in (
                        "secretsdump", "psexec", "wmiexec", "smbexec", "atexec", "dcomexec",
                        "getuserspns", "getnpusers")},
    "dos": {"slowloris", "slowhttptest", "thc-ssl-dos", "t50", "goldeneye"},
    "vuln_scripts": {"nikto", "nuclei", "wpscan", "joomscan", "droopescan"},
}

def rule_of(cmd):
    """The PeTe rule a command falls under, for the tools it can be told by (brute force,
    spraying, exploitation, denial of service, vulnerability scripts, credentials, root),
    or None: then only the scope decides."""
    words, prog = _words(cmd), prog_of(cmd)
    for rule, tools in RULE_TOOLS.items():
        if prog in tools:
            return "brute_force" if prog == "wpscan" and ("-P" in words or "--passwords" in words) else rule
    if prog == "nmap":
        scripts = [s.lower() for s in _nse_scripts(cmd)]
        if any("brute" in s for s in scripts):
            return "brute_force"
        if "exploit" in scripts or "dos" in scripts:
            return "exploitation" if "exploit" in scripts else "dos"
        if "unsafe=1" in cmd or any("vuln" in s or s == "intrusive" for s in scripts):
            return "vuln_scripts"
    if prog in ("hping3", "hping") and any(w.startswith("--flood") for w in words):
        return "dos"
    opts = {w: words[i + 1] for i, w in enumerate(words[:-1]) if w.startswith("-")}
    if prog in _tool_group("netexec"):
        if any(v.endswith((".txt", ".lst")) or "/" in v for k, v in opts.items() if k in ("-u", "-p")):
            return "password_spraying"
        if any(v.strip("'\"") for k, v in opts.items() if k in ("-p", "-H")):
            return "credentialed_enum"
    if prog in ("smbclient", "rpcclient") and "%" in opts.get("-U", "").rstrip("%"):
        return "credentialed_enum"
    if prog == "ldapsearch" and ("-w" in opts or "-W" in words):
        return "credentialed_enum"
    if words and os.path.basename(words[0]) in ("sudo", "doas"):
        return "root_commands"
    return None

_RULE_ORDER = {"deny": 0, "ask": 1, "allow": 2}

def pete_rule_for(cmd, rules=None):
    """(rule, value) that decides a command run by an assistant: of the rules it falls
    under (its tool, and credentialed_enum for a {{jwt}}, {{bearer}} or {{cookie}} token),
    the strictest. (None, None) when only the scope decides."""
    found = [r for r in (rule_of(cmd), "credentialed_enum" if TOKEN_PLACEHOLDER.search(cmd) else None) if r]
    if not found:
        return None, None
    vals = [(r, (rules or RULE_DEFAULTS).get(r) or RULE_DEFAULTS.get(r, "ask")) for r in found]
    return min(vals, key=lambda rv: _RULE_ORDER.get(rv[1], 1))

def _shot_inner(words):
    """The command a 'pentrail shot ...' line runs, after shot's own options ([] for
    shot --last); None when the line is not a shot."""
    if len(words) < 2 or os.path.basename(words[0]) != "pentrail" or words[1] != "shot":
        return None
    i = 2
    while i < len(words):
        w = words[i]
        if w == "--":
            return words[i + 1:]
        if w in ("-l", "--label", "--by", "--why", "--mark", "--ok", "--dim", "--redraw", "-T", "--technique"):
            i += 2
        elif w.startswith("--last"):
            return []
        elif w.startswith("-"):
            i += 1
        else:
            return words[i:]
    return []

def _clip(s, n=90):
    return s if len(s) <= n else s[:n - 1] + "…"

def _pretool(decision, reason, note):
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                   "permissionDecisionReason": reason},
            **({"systemMessage": note} if note else {})}

def ai_pretooluse(data):
    """The guardrail before every Bash or WebFetch call PeTe makes. Denies a command aimed
    at a host outside the scope, a command aimed at an in-scope host that does not go
    through 'pentrail shot' (so it is checked and recorded), scope overrides, edits of the
    scope, logbook and PeTe's own files, and tools the PeTe rules deny; asks you about
    tools they mark 'ask'. Everything else (pentrail itself, local work, tooling hosts)
    gets no decision from here: Claude Code's permission rules decide."""
    tool, tin = data.get("tool_name"), data.get("tool_input") or {}
    if tool not in ("Bash", "WebFetch") or not isinstance(tin, dict):
        return None
    d = ai_project(data.get("cwd"), fallback=False)
    if not d:
        return {"systemMessage": f"{SYM['warn']} pentrail guard: no pentrail project in this folder, "
                                 "so commands are not scope-checked."}
    st = load_state(d)
    if st.get("halted"):                  # kill switch: PeTe does nothing until the tester clears it
        h = st["halted"]
        return _pretool("deny", "pentrail is halted (the tester hit the kill switch"
                        + (f": {h['reason']}" if h.get("reason") else "")
                        + "). Stop here and do nothing until they clear it with 'pentrail panic --clear'.",
                        f"{SYM['err']} pentrail guard: halted (panic) - every command is blocked.")
    scope = Scope(d, st)
    cwd = data.get("cwd") or os.getcwd()
    if tool == "WebFetch":
        url = str(tin.get("url") or "")
        host = _url_host(url)[0]
        if not host:
            return None
        if scope.verdict(host) == "unknown" and _ip_obj(host) is None:
            scope.lookup([host])
            _save_lookups(d, st, scope)
        v = scope.verdict(host)
        if v in ("in", "conflict"):
            why = (f"{url} is a target ({VERDICT_TEXT[v]}). PeTe reaches targets only through pentrail, so the "
                   f"request is scope-checked and recorded. Run it as: pentrail shot -q --by pete --why '<why>' -l web -- "
                   f"curl -sk '{url}'")
        elif v == "out":
            why = f"{host} is out of scope ({scope.entry_for(host)}). Leave it alone."
        else:
            return None
        log_event("scope", f"hook blocked: fetch {url}  [{VERDICT_TEXT[v]}]", d)
        return _pretool("deny", why, f"{SYM['err']} pentrail guard stopped a fetch of {_clip(url, 60)}: {VERDICT_TEXT[v]}")
    cmd = str(tin.get("command") or "")
    if not cmd.strip():
        return None
    if _OVERRIDE.search(cmd):
        log_event("scope", f"hook blocked: {cmd}  [scope override]", d)
        return _pretool("deny", "Scope overrides (scope-ok, PENTRAIL_SCOPE_OK) are for the tester, never for PeTe. "
                                "Leave the host alone and tell the tester why you wanted it.",
                        f"{SYM['err']} pentrail guard stopped a scope override: {_clip(cmd, 60)}")
    env = project_env(d)
    env.update(os.environ)
    rules = pete_rules(d)
    deny, ask, sends = [], [], []
    for part in split_cmdline(expand_vars(cmd, env)):
        words, prog = _words(part), prog_of(part)
        inner = _shot_inner(words)
        if inner and os.path.basename(inner[0]) == "pentrail" and _GUARD_CMDS.match(" ".join(inner[1:])):
            deny.append(("changes PeTe's guardrails", f"`{_clip(part)}` wraps a pentrail command that changes the "
                         "scope, the scope guard, the PeTe rules or PeTe itself in a shot: that is the tester's to run."))
            continue
        if prog == "pentrail" and inner is None:
            i = next((k for k, w in enumerate(words) if os.path.basename(w) == "pentrail"), len(words))
            if _GUARD_CMDS.match(" ".join(words[i + 1:])):
                deny.append(("changes PeTe's guardrails", f"`{_clip(part)}` changes the scope, the scope guard, "
                             "the PeTe rules or PeTe itself, or opens your shell: that is the tester's to run."))
            elif words[i + 1:i + 2] == ["browser"] and any(w.split("=")[0] in ("--allow", "--proxy") for w in words):
                deny.append(("widens the browser's reach", f"`{_clip(part)}`: --allow and --proxy let the browser go "
                             "beyond the scope; that is the tester's to decide."))
            elif words[i + 1:i + 2] == ["browser"]:    # a window for the tester, or a headless look
                rule = "web_content_discovery" if "--headless" in words else "browser_login"
                val = (rules or RULE_DEFAULTS).get(rule) or RULE_DEFAULTS.get(rule, "ask")
                if val == "deny":
                    deny.append((f"PeTe rule {rule}: deny", f"`{_clip(part)}` falls under {rule}, which the PeTe "
                                 "rules deny (0-scope/scope.md)."))
                elif val != "allow":
                    ask.append(f"PeTe rule {rule}: {val}. PeTe wants to open "
                               + ("a headless browser on" if rule != "browser_login" else
                                  "a browser window for you to log in on") + f": {_clip(part, 120)}")
            continue                                   # pentrail's own commands guard themselves
        if touches_secret_store(d, inner if inner is not None else words, cwd):
            deny.append(("reads the credential store", f"`{_clip(part)}` reads state.json, loot/ or the browser "
                         "profile, where pentrail keeps credentials and tokens. Use pentrail's own commands "
                         "(they mask them), or {{jwt}} / {{cookie}} in a shot to use a token without seeing it. "
                         "To search the evidence, point the tool at a folder without them, such as 1-enum/."))
            continue
        if inner is None and _PROTECTED.search(part) and (prog not in _READERS or ">" in part):
            deny.append(("edits the tester's files", f"`{_clip(part)}` would change a file that is the tester's: "
                         "PeTe does not edit 0-scope/, the logbook, state.json, CLAUDE.md or .claude/."))
            continue
        target = " ".join(shlex.quote(w) for w in inner) if inner is not None else part
        rule, val = pete_rule_for(target, rules) if target else (None, None)
        if rule:
            if val == "deny":
                why = ("cracks hashes locally. PeTe does not crack in place: surface the hash instead (record it "
                       "with pentrail cred add, show the tester) and ask - cracking often belongs on a GPU box "
                       "outside pentrail. The tester can change cracking in 0-scope/scope.md."
                       if rule == "cracking" else
                       f"falls under {rule}, which the PeTe rules deny (0-scope/scope.md). It is the tester's "
                       "to run, if at all.")
                deny.append((f"PeTe rule {rule}: deny", f"`{_clip(target)}` " + why))
            elif val != "allow":
                extra = " Surfacing the hash for a GPU box is often the better call." if rule == "cracking" else ""
                ask.append(f"PeTe rule {rule}: {val}. PeTe wants to run: {_clip(target, 120)}" + extra)
        if inner is None:
            sends.append(part)                         # 'pentrail shot' checks its own scope
    bad, inside = [], []
    for part in sends:
        res, _ = guard_verdicts(scope, part, cwd)
        bad += [(t, v, why) for t, v, why in res if v in ("out", "unknown", "conflict", "none")]
        if any(v == "in" for _, v, _ in res):
            inside.append((part, [t for t, v, _ in res if v == "in"]))
    if sends:
        _save_lookups(d, st, scope)
        if bad:
            deny.append((f"not in scope: {', '.join(t for t, _, _ in bad)}",
                         "Not in scope: " + ", ".join(f"{t} ({VERDICT_TEXT[v]}{': ' + why if why else ''})"
                                                      for t, v, why in bad)
                         + (". No scope is set yet: the tester adds it with pentrail scope add."
                            if any(v == "none" for _, v, _ in bad) else
                            ". Leave it alone; if it should be in scope, tell the tester (they edit the scope).")))
        elif inside:
            first = inside[0][0]
            label = re.sub(r"[^A-Za-z0-9._-]", "-", prog_of(first) or "cmd")[:16] or "cmd"
            one = re.sub(r"\s+(?:\d?>>?|<)\s*\S+", "", first)       # shot keeps the output itself
            hosts = ", ".join(sorted({t for _, ts in inside for t in ts}))
            deny.append((f"{hosts} in scope, not through pentrail shot",
                         f"This command reaches {hosts} (in scope) outside pentrail, so it would not be checked or "
                         f"recorded. Run it as: pentrail shot -q --by pete --why '<why you run it>' -l {label} -- {one}"
                         + (" (pentrail shot runs one program without a shell: drop pipes and redirects, and write "
                            "the tool's output to 1-enum/scans/ so pentrail reads it)"
                            if len(sends) > 1 or one != first or re.search(r"[|<>]", cmd) else "")))
    if deny:
        log_event("scope", f"hook blocked: {cmd}  [{'; '.join(x for x, _ in deny)}]", d)
        return _pretool("deny", " ".join(x for _, x in deny),
                        f"{SYM['err']} pentrail guard stopped: {_clip(cmd, 70)} ({deny[0][0]})")
    if ask:
        return _pretool("ask", " ".join(ask), "")
    return None

def ai_sessionstart(data):
    """Session start: the brief goes into PeTe's context, you get a one-line greeting,
    and a new session is named after the project."""
    d = ai_project(data.get("cwd"), fallback=False)
    if not d:
        return {"systemMessage": f"{SYM['warn']} pentrail: no pentrail project in this folder, "
                                 "so PeTe starts without a session brief."}
    st = load_state(d)
    openv = sum(1 for v in st["vectors"] if v["status"] in ("open", "working"))
    out = {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": ai_brief(d, st)},
           "systemMessage": f"PeTe {_u('◕‿◕', '(o_o)')} ready {SYM['dot']} {d.name} {SYM['dot']} active box "
                            f"{st.get('target') or '-'} {SYM['dot']} {len(st['hosts'])} host(s), {openv} open lead(s) "
                            f"{SYM['dot']} scope guard and PeTe rules on"}
    if data.get("source") in ("startup", "fork") and not data.get("session_title"):
        out["hookSpecificOutput"]["sessionTitle"] = f"PeTe {SYM['dot']} {d.name}"
    return out

def ai_statusline(data):
    """The line under Claude Code's prompt while PeTe works: the project, the active box,
    the phase, open leads, what runs now and the scope guard. It only reads."""
    ws = data.get("workspace") if isinstance(data.get("workspace"), dict) else {}
    d = ai_project(ws.get("current_dir") or data.get("cwd"), fallback=False)
    col = (lambda code: "") if os.environ.get("NO_COLOR") else (lambda code: code)   # Claude Code shows colours
    m, b, dim, n = col("\033[35m"), col("\033[1m"), col("\033[2m"), col("\033[0m")
    dot = f" {dim}{SYM['dot']}{n} "
    if not d:
        return f"{m}PeTe{n}{dot}{dim}no pentrail project here{n}"
    st = load_state(d)
    openv = sum(1 for v in st["vectors"] if v["status"] in ("open", "working"))
    gm = guard_mode()
    parts = [f"{m}PeTe {_u('◕‿◕', '(o_o)')}{n}", f"{b}{d.name}{n}", f"box {st.get('target') or '-'}",
             st.get("phase") or "enum", f"{openv} open lead(s)"]
    running = len(running_now(d))
    if running:
        parts.append(f"{col(chr(27) + '[36m')}{SYM['run']} {running} running{n}")
    parts.append(f"guard {col({'strict': chr(27) + '[32m', 'warn': chr(27) + '[33m'}.get(gm, chr(27) + '[31m'))}{gm}{n}")
    return dot.join(parts)

def ai_hook_main(argv):
    """'pentrail ai hook pretooluse|sessionstart', run by Claude Code: the hook JSON comes
    on stdin, one JSON object goes to stdout. Anything else pentrail would print is held
    back, so it cannot spoil that object. A guard that fails, fails closed."""
    event = (argv[0] if argv else "").lower().replace("_", "").replace("-", "")
    try:
        raw = sys.stdin.read()
    except (OSError, ValueError):
        raw = ""
    try:
        data = json.loads(raw) if raw.strip() else {}
        if not isinstance(data, dict):
            raise ValueError("not a JSON object")
    except ValueError:
        print(json.dumps({"systemMessage": f"{SYM['warn']} pentrail guard: could not read the hook input, "
                                           "so this call was not checked."}))
        return 0
    handler = {"pretooluse": ai_pretooluse, "sessionstart": ai_sessionstart}.get(event)
    if not handler:
        print(f"pentrail ai hook: unknown event '{argv[0] if argv else ''}' (pretooluse, sessionstart)",
              file=sys.stderr)
        return 1
    held = io.StringIO()
    try:
        with redirect_stdout(held):
            out = handler(data)
    except Exception as e:                      # the guard must not crash its way open
        out = (_pretool("deny", f"pentrail's guard failed on this call ({type(e).__name__}: {e}), so it was "
                                "not run. Tell the tester.", f"{SYM['err']} pentrail guard error: {e}")
               if event == "pretooluse" else {"systemMessage": f"{SYM['warn']} pentrail: no brief ({e})"})
    if out:
        print(json.dumps(out))
    return 0

# --- installing the AI layer ------------------------------------------------------------
# 'pentrail setup' copies the checkout's ai/ folder to ~/.local/share/pentrail/ai;
# 'pentrail ai install' puts it into one project; 'pentrail ai remove' takes out only
# what it put there. The stamp .claude/pentrail-ai.json remembers the version, a hash of
# every file it wrote and every settings entry it added.
AI_SHARE = Path(os.environ.get("XDG_DATA_HOME") or HOME / ".local" / "share") / "pentrail" / "ai"
AI_STAMP = ".claude/pentrail-ai.json"
AI_MISSING = ("The AI layer is not on this machine yet. Run 'pentrail setup' from your pentrail checkout "
              "(its step 'AI layer for Claude Code' copies it to ~/.local/share/pentrail/ai), or point "
              "pentrail at the checkout: pentrail config src_repo <path>")

def _ai_ok(p):
    return bool(p) and (Path(p) / "claude" / "CLAUDE.md").is_file() and (Path(p) / "VERSION").is_file()

def _ai_version(p):
    return _read(Path(p) / "VERSION") or "?"

def _vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "")) or (0,)

def _ai_checkout():
    """The ai/ folder of a pentrail checkout: the one this script runs from, the one you
    stand in, or the one setup remembered (src_repo). None when there is none."""
    def cands():
        yield Path(__file__).resolve().parent
        yield _git_root(Path.cwd())
        if CFG.get("src_repo"):
            yield Path(CFG["src_repo"])
    return next((Path(c) / "ai" for c in cands()
                 if c and (Path(c) / "pentrail.py").is_file() and _ai_ok(Path(c) / "ai")), None)

def ai_source():
    """The AI layer that goes with the pentrail you run: the ai/ folder next to this script
    (a checkout), else the copy 'pentrail setup' keeps in ~/.local/share/pentrail/ai, else
    the ai/ folder of the checkout setup remembered. None when there is none."""
    cands = [Path(__file__).resolve().parent / "ai", AI_SHARE]
    if CFG.get("src_repo"):
        cands.append(Path(CFG["src_repo"]) / "ai")
    return next((p for p in cands if _ai_ok(p)), None)

def ai_share_install(src, dry=False):
    """Copy a checkout's ai/ folder to ~/.local/share/pentrail/ai, with a stamp saying
    which version came from where. Returns (the version that was there or None, the new one)."""
    old = _ai_version(AI_SHARE) if _ai_ok(AI_SHARE) else None
    new = _ai_version(src)
    if dry or Path(src).resolve() == AI_SHARE.resolve():
        return old, new
    AI_SHARE.parent.mkdir(parents=True, exist_ok=True)
    tmp = AI_SHARE.with_name("ai.new")
    shutil.rmtree(tmp, ignore_errors=True)
    shutil.copytree(src, tmp, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git"))
    (tmp / ".stamp.json").write_text(json.dumps({"version": new, "source": str(src), "copied": _now(),
                                                 "pentrail": VERSION}, indent=2) + "\n")
    if AI_SHARE.is_symlink():
        AI_SHARE.unlink()
    shutil.rmtree(AI_SHARE, ignore_errors=True)
    tmp.rename(AI_SHARE)
    return old, new

def ai_share_remove():
    """Delete the copy setup made (never anything in a project). True if there was one."""
    if not (AI_SHARE.exists() or AI_SHARE.is_symlink()):
        return False
    if AI_SHARE.is_symlink():
        AI_SHARE.unlink()
    else:
        shutil.rmtree(AI_SHARE, ignore_errors=True)
    try:
        AI_SHARE.parent.rmdir()                     # ~/.local/share/pentrail, when empty
    except OSError:
        pass
    return True

def _ai_stamp(d):
    try:
        s = json.loads((Path(d) / AI_STAMP).read_text())
        return s if isinstance(s, dict) else {}
    except (OSError, ValueError):
        return {}

def _ai_projects():
    """The projects that have the AI layer, with their stamps."""
    return [(d, s) for d in _projects() for s in [_ai_stamp(d)] if s]

def _sha_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def _free_name(p):
    """p, or p.1, p.2 ...: the first name not taken (for backups)."""
    q, k = p, 1
    while q.exists():
        q, k = p.with_name(f"{p.name}.{k}"), k + 1
    return q

def insert_rules(d, block):
    """Put the PeTe rules into scope.md once, at the end of '## Rules of engagement' (a new
    section of that name when it is gone). False when they are there already."""
    f = Path(d) / SCOPE_DOC
    text = f.read_text() if f.exists() else ""
    if "<!-- pentrail:rules -->" in text:
        return False
    lines, body = text.split("\n"), block.rstrip("\n").split("\n")
    idx = next((i for i, l in enumerate(lines) if re.match(r"#{1,6}\s*rules of engagement\b", l.strip(), re.I)), None)
    if idx is None:
        at = next((i for i, l in enumerate(lines) if l.startswith("## Resolved into the scope")), len(lines))
        lines[at:at] = ["## Rules of engagement", ""] + body + [""]
    else:
        end = idx + 1
        while end < len(lines) and not re.match(r"#{1,2}\s", lines[end]):
            end += 1
        while end > idx + 1 and not lines[end - 1].strip():
            end -= 1
        lines[end:end] = [""] + body
    f.write_text("\n".join(lines))
    return True

def _rules_from(src):
    m = RULES_RE.search(_read(Path(src) / "claude" / "rules.md") + "\n")
    return m.group(0) if m else RULES_BLOCK

def _settings_sync(path, ours, prev):
    """Merge our settings into the settings file at 'path', never overwriting yours: rule
    lists are joined, hook groups added once, env and other keys set only when they are
    missing. What an earlier install added and 'ours' no longer has is taken out (so
    ours={} takes all of it out). Returns (the merged settings, what is ours in them)."""
    try:
        cur = json.loads(path.read_text()) if path.exists() else {}
    except ValueError as e:
        die(f"{path} is not valid JSON ({e}); fix it or move it away, then run this again")
    perm, hooks, env = (cur.get(k, {}) if isinstance(cur, dict) else None for k in ("permissions", "hooks", "env"))
    if not all(isinstance(x, dict) for x in (cur, perm, hooks, env)) \
            or not all(isinstance(v, list) for v in [*(perm.get(k, []) for k in ("allow", "ask", "deny")),
                                                     *hooks.values()]):
        die(f"{path} has an unexpected shape; fix it or move it away, then run this again")
    prev = prev or {}
    mine = {"permissions": {}, "hooks": {}, "env": [], "keys": []}
    cur["permissions"], cur["hooks"], cur["env"] = perm, hooks, env
    for kind in ("allow", "ask", "deny"):
        want, had = ours.get("permissions", {}).get(kind, []), prev.get("permissions", {}).get(kind, [])
        lst = [r for r in perm.get(kind, []) if r in want or r not in had]      # our old ones go
        new = [r for r in want if r not in lst]
        perm[kind] = lst + new
        mine["permissions"][kind] = [r for r in want if r in had or r in new]
        if not perm[kind]:
            del perm[kind]
    for ev in sorted(set(ours.get("hooks", {})) | set(prev.get("hooks", {}))):
        want, had = ours.get("hooks", {}).get(ev, []), prev.get("hooks", {}).get(ev, [])
        groups = [g for g in hooks.get(ev, []) if g in want or g not in had]
        new = [g for g in want if g not in groups]
        hooks[ev] = groups + new
        mine["hooks"][ev] = [g for g in want if g in had or g in new]
        if not hooks[ev]:
            del hooks[ev]
    for k in set(prev.get("env", [])) - set(ours.get("env", {})):
        env.pop(k, None)
    for k, v in ours.get("env", {}).items():
        if k not in env or k in prev.get("env", []):
            env[k] = v
            mine["env"].append(k)
    rest = {k: v for k, v in ours.items() if k not in ("permissions", "hooks", "env")}
    for k in set(prev.get("keys", [])) - set(rest):
        cur.pop(k, None)
    for k, v in rest.items():
        if k not in cur or k in prev.get("keys", []):
            cur[k] = v
            mine["keys"].append(k)
    for k in ("permissions", "hooks", "env"):
        if not cur[k]:
            del cur[k]
    return cur, mine

def _group_skills(changes, verb):
    """'<verb> .claude/skills/x/SKILL.md' lines folded into one when there are many."""
    many = [c for c in changes if c.startswith(f"{verb} .claude/skills/")]
    if len(many) <= 3:
        return changes
    at = changes.index(many[0])
    rest = [c for c in changes if c not in many]
    return rest[:at] + [f"{verb} {len(many)} skills {'in' if verb == 'wrote' else 'from'} .claude/skills/"] + rest[at:]

def ai_install(d, src):
    """Put the AI layer from 'src' into project d. Safe to run again: it replaces only what
    it installed itself, keeps your own CLAUDE.md (or a file of ours you changed) as a .bak,
    merges .claude/settings.json and inserts the PeTe rules into scope.md once. Returns
    what changed ([] when nothing did)."""
    d, src = Path(d).resolve(), Path(src)
    with locked(d):
        ensure_layout(d)                                # keeps the project folder at 700
        stamp, changes, files = _ai_stamp(d), [], {}
        ours = json.loads((src / "claude" / "settings.json").read_text())
        ours.setdefault("env", {})["PENTRAIL_PROJECT"] = str(d)   # PeTe's commands go to this project
        sf = d / ".claude" / "settings.json"
        created = stamp.get("settings_created", not sf.exists())
        merged, mine = _settings_sync(sf, ours, stamp.get("settings"))   # first: it stops on a bad file
        (d / ".claude").mkdir(mode=0o700, exist_ok=True)
        wanted = [("CLAUDE.md", src / "claude" / "CLAUDE.md")] + [
            (f".claude/skills/{p.name}/SKILL.md", p / "SKILL.md")
            for p in sorted((src / "claude" / "skills").iterdir()) if (p / "SKILL.md").is_file()]
        for relp, srcf in wanted:
            dst, want = d / relp, srcf.read_bytes()
            if dst.is_file() and dst.read_bytes() != want and _sha_file(dst) != stamp.get("files", {}).get(relp):
                bak = _free_name(dst.with_name(dst.name + ".bak"))
                dst.rename(bak)
                changes.append(f"kept your {relp} as {rel(d, bak)}")
            if not dst.is_file() or dst.read_bytes() != want:
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(want)
                changes.append(f"wrote {relp}")
            files[relp] = hashlib.sha256(want).hexdigest()
        changes = _group_skills(changes, "wrote")
        for relp, h in (stamp.get("files") or {}).items():      # skills the layer no longer has
            p = d / relp
            if relp not in files and p.is_file() and _sha_file(p) == h:
                p.unlink()
                changes.append(f"removed {relp}")
                try:
                    p.parent.rmdir()
                except OSError:
                    pass
        text = json.dumps(merged, indent=2) + "\n"
        if not sf.exists() or sf.read_text() != text:
            _atomic_write(sf, text)
            changes.append("merged .claude/settings.json" if not created else "wrote .claude/settings.json")
        if insert_rules(d, _rules_from(src)):
            changes.append("added the PeTe rules to 0-scope/scope.md")
        new = {"version": _ai_version(src), "source": str(src), "pentrail": VERSION, "files": files,
               "settings": mine, "settings_created": created}
        if changes or {k: v for k, v in stamp.items() if k != "installed"} != new:
            _atomic_write(d / AI_STAMP, json.dumps(dict(new, installed=_now()), indent=2) + "\n")
        if changes:
            log_event("ai", f"PeTe {new['version']} installed: {'; '.join(changes)}", d)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    return changes

def ai_remove(d):
    """Take the AI layer out of project d: only what it installed, and only the files you
    did not change since; your own CLAUDE.md comes back from CLAUDE.md.bak. The PeTe
    rules stay in scope.md. Returns what changed, or None when it was not installed."""
    d = Path(d).resolve()
    with locked(d):
        stamp = _ai_stamp(d)
        if not stamp:
            return None
        changes, sf = [], d / ".claude" / "settings.json"
        rest = _settings_sync(sf, {}, stamp.get("settings"))[0] if sf.exists() else None  # first: it stops on a bad file
        for relp, h in (stamp.get("files") or {}).items():
            p = d / relp
            if p.is_file() and _sha_file(p) == h:
                p.unlink()
                changes.append(f"removed {relp}")
            elif p.is_file():
                changes.append(f"kept {relp}: you changed it")
        bak = d / "CLAUDE.md.bak"
        if bak.is_file() and not (d / "CLAUDE.md").exists():
            bak.rename(d / "CLAUDE.md")
            changes.append("put your CLAUDE.md back")
        if rest is not None:
            if not rest and stamp.get("settings_created"):
                sf.unlink()
                changes.append("removed .claude/settings.json")
            else:
                _atomic_write(sf, json.dumps(rest, indent=2) + "\n")
                changes.append("took PeTe's entries out of .claude/settings.json")
        (d / AI_STAMP).unlink()
        for p in sorted((d / ".claude").rglob("*"), key=lambda p: len(p.parts), reverse=True) + [d / ".claude"]:
            if p.is_dir():
                try:
                    p.rmdir()                               # empty folders only
                except OSError:
                    pass
        changes = _group_skills(changes, "removed")
        left = sorted(rel(d, f) for f in (d / ".claude").rglob("*") if f.is_file()) if (d / ".claude").is_dir() else []
        if left:
            changes.append(f"left yours: {', '.join(left[:4])}{', ...' if len(left) > 4 else ''}")
        log_event("ai", f"PeTe removed: {'; '.join(changes)} (the PeTe rules stay in 0-scope/scope.md)", d)
    return changes

def _launcher_version():
    """The version of the 'pentrail' on your PATH (the one the hooks run), or None."""
    exe = shutil.which("pentrail")
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=10,
                             env=dict(os.environ, NO_COLOR="1")).stdout
    except (OSError, subprocess.TimeoutExpired):
        return "?"
    m = re.search(r"pentrail (\S+)", out)
    return m.group(1) if m else "?"

def _launcher_note(v, want=None):
    """(level, why) when the hooks cannot run the launcher of version v (err), or it is
    older than the AI layer 'want' (warn); None when all is well."""
    if v is None:
        return "err", "'pentrail' is not on your PATH, and the hooks run it from there: 'pentrail setup' puts it there"
    if _vtuple(v) < (1, 6):
        return "err", (f"the 'pentrail' on your PATH is {v}; the hooks need 1.6 or newer and block every "
                       f"command until then: pentrail update (or pentrail setup)")
    if want and _vtuple(v) < _vtuple(want):
        return "warn", f"the 'pentrail' on your PATH is {v}, older than PeTe {want}: pentrail update"
    return None

def ai_status_rows(d, src):
    """[(state, label, text)] for 'pentrail ai status'; state is ok, warn, err or info."""
    rows, stamp = [], _ai_stamp(d) if d else {}
    avail, inst = (_ai_version(src) if src else None), stamp.get("version")
    if d:
        rows.append(("ok", "installed", f"PeTe {inst}  {DIM}since {stamp.get('installed', '?')}{N}") if inst
                    else ("err", "installed", f"no  {DIM}(pentrail ai install {d.name}){N}"))
    rows.append(("ok", "available", f"PeTe {avail}  {DIM}{_tilde(src)}{N}") if src
                else ("warn", "available", f"none on this machine  {DIM}(pentrail setup){N}"))
    if inst and avail and _vtuple(avail) > _vtuple(inst):
        rows.append(("warn", "update", f"PeTe {avail} is there: pentrail ai update {d.name}"))
    if inst:
        files = stamp.get("files") or {}
        missing = [f for f in files if not (d / f).is_file()]
        changed = [f for f in files if (d / f).is_file() and _sha_file(d / f) != files[f]]
        nskill = sum(1 for f in files if f.startswith(".claude/skills/"))
        rows.append(("err", "files", f"missing: {', '.join(missing)}  {DIM}(pentrail ai update){N}") if missing
                    else ("ok", "files", f"CLAUDE.md and {nskill} skills"))
        if changed:
            rows.append(("info", "changed", f"by you: {', '.join(changed)}  {DIM}(an update keeps them as .bak){N}"))
        try:
            s = json.loads((d / ".claude" / "settings.json").read_text())
        except (OSError, ValueError):
            s = {}
        hk = json.dumps(s.get("hooks", {}))
        lost = [n for n, c in (("guardrail", "ai hook pretooluse"), ("session brief", "ai hook sessionstart"))
                if c not in hk]
        rows.append(("err", "hooks", f"missing: {', '.join(lost)}  {DIM}(pentrail ai update){N}") if lost
                    else ("ok", "hooks", "the guardrail and the session brief"))
        pin = (s.get("env") or {}).get("PENTRAIL_PROJECT")
        rows.append(("ok", "project", "PENTRAIL_PROJECT points here") if pin == str(d)
                    else ("warn", "project", f"PENTRAIL_PROJECT is {pin or 'not set'}  {DIM}(pentrail ai update){N}"))
    if d:
        has = "<!-- pentrail:rules -->" in _read(d / SCOPE_DOC)
        rows.append(("ok", "rules", "the PeTe rules are in 0-scope/scope.md") if has
                    else ("warn" if inst else "info", "rules", "not in 0-scope/scope.md  "
                          f"{DIM}(pentrail ai install adds them){N}"))
    v = _launcher_version()
    note = _launcher_note(v, inst or avail)
    rows.append(note and (note[0], "launcher", note[1])
                or ("ok", "launcher", f"the hooks run pentrail {v}  {DIM}{_tilde(shutil.which('pentrail'))}{N}"))
    cc = shutil.which("claude")
    rows.append(("ok", "claude", f"Claude Code  {DIM}{_tilde(cc)}{N}") if cc
                else ("warn", "claude", f"Claude Code not found  {DIM}(https://code.claude.com){N}"))
    return rows

def _tilde(p):
    """A path for the screen: ~/... when it is under your home folder."""
    try:
        return "~/" + str(Path(p).relative_to(HOME))
    except ValueError:
        return str(p)

def _cd(p):
    """A cd command for p that you can paste: cd ~/pentests/box1."""
    t = _tilde(p)
    return "cd " + ("~/" + shlex.quote(t[2:]) if t.startswith("~/") else shlex.quote(t))

def _ai_target(name):
    """The project an 'ai' command works on: the one named, else the active one."""
    if name:
        d = resolve_project(name)
        if not d or not ((d / "state.json").exists() or (d / "logbook.md").exists()):
            die(f"No pentrail project '{name}' (see 'pentrail list')")
        return Path(d).resolve()
    return Path(require_engagement()).resolve()

def ai_installed_msg(d, changes, old=None):
    """What 'ai install', 'ai update' and 'new --ai' print."""
    stamp = _ai_stamp(d)
    ver, nskill = stamp.get("version", "?"), sum(1 for f in stamp.get("files", {}) if "/skills/" in f)
    if not changes:
        print_pete(f"{BOLD}PeTe {ver}{N} is in {BOLD}{d.name}{N} already", f"{DIM}nothing to change{N}")
    else:
        print_pete(f"{BOLD}PeTe {ver}{N} is in {BOLD}{d.name}{N}" + (f"  {DIM}(was {old}){N}" if old else ""),
                   f"{DIM}CLAUDE.md {SYM['dot']} {nskill} skills {SYM['dot']} guardrail hooks {SYM['dot']} "
                   f"PeTe rules in 0-scope/scope.md{N}",
                   f"start it:  {G}{_cd(d)} && claude{N}")
        for c in changes:
            print(f"      {DIM}{SYM['dot']} {c}{N}")
    note = _launcher_note(_launcher_version(), ver)
    if note:
        warn(note[1])

AI_USAGE = ("Usage: pentrail ai install|update|remove|status [project]   |   pentrail ai update|status --all"
            "   |   pentrail ai brief   |   pentrail ai hook pretooluse|sessionstart, ai statusline (run by Claude Code)"
            "   ('pentrail pete ...' is the same)")
AI_MARK = {"ok": (G, "ok"), "warn": (Y, "warn"), "err": (R, "err"), "info": (B, "info")}

def cmd_ai(args):
    """PeTe, the AI layer: put it into a project, update or remove it, its status, the
    session brief, and the hooks Claude Code calls."""
    act, rest = (args.action or "").lower(), list(args.rest or [])
    bare = not act                              # 'pentrail ai' / 'pentrail pete': the status, and what next
    act = act or "status"
    if act == "hook":
        sys.exit(ai_hook_main(rest))
    flags, names = {a for a in rest if a.startswith("-")}, [a for a in rest if not a.startswith("-")]
    if act == "brief":
        d = ai_project(fallback=True)
        if not d:
            die("No pentrail project here and none active: pentrail new <name> <target>")
        st = load_state(d)
        if sys.stdout.isatty():
            print_pete(f"{BOLD}PeTe{N} {DIM}the pentrail assistant{N}",
                       f"session brief for {BOLD}{d.name}{N}",
                       f"{DIM}what PeTe reads when a Claude Code session starts{N}")
            print()
        print(ai_brief(d, st))
        return
    if act not in ("install", "update", "remove", "status") or len(names) > 1 or flags - {"--all"} \
            or (flags and (names or act in ("install", "remove"))):
        die(AI_USAGE)
    every = "--all" in flags
    if act == "status":
        src = ai_source()
        if every:
            have = _ai_projects()
            newer = lambda s: src and _vtuple(_ai_version(src)) > _vtuple(s.get("version"))
            box(f"PeTe {SYM['dot']} {len(have)} project(s)", ([
                f"{Y + SYM['warn'] if newer(s) else G + SYM['ok']}{N} {d.name:<20} PeTe {s.get('version', '?')}"
                f"  {DIM}since {s.get('installed', '?')}{N}" for d, s in have]
                or [f"{DIM}none yet: pentrail ai install <project>{N}"])
                + [f"{DIM}available: PeTe {_ai_version(src)} ({_tilde(src)}){N}" if src
                   else f"{DIM}available: none on this machine (pentrail setup){N}"])
            return
        d = _ai_target(names[0]) if names else current_dir()
        d = Path(d).resolve() if d else None
        rows = ai_status_rows(d, src)
        box(f"PeTe {SYM['dot']} {d.name}" if d else "PeTe", [
            f"{AI_MARK[s][0]}{SYM[AI_MARK[s][1]]}{N} {DIM}{label:<9}{N} {text}" for s, label, text in rows])
        if bare:
            have = bool(d and _ai_stamp(d))
            steps = ([("start it", f"{_cd(d)} && claude", ""),
                      ("what it did", "pentrail trace --by pete", "each step with its why"),
                      ("do it again", "pentrail runbook --by pete -o rerun.sh", ""),
                      ("its brief", "pentrail pete brief", "what PeTe reads at the start")]
                     if have else
                     [("put it in", "pentrail pete install" + (f" {d.name}" if d else ""), ""),
                      ("no layer yet?", "pentrail setup", "from your pentrail checkout")])
            steps = [f"{a:<14} {G}{b}{N}" + (f"   {DIM}({c}){N}" if c else "") for a, b, c in steps]
            print("\n".join(f"  {x}" for x in steps))
            print(f"  {DIM}all of it: pentrail help ai{N}")
        sys.exit(1 if any(s == "err" for s, _, _ in rows) else 0)
    if act == "remove":
        d = _ai_target(names[0] if names else None)
        changes = ai_remove(d)
        if changes is None:
            info(f"PeTe is not in {d.name} ({AI_STAMP} is not there), so there is nothing to remove.")
            return
        ok(f"PeTe is out of {BOLD}{d.name}{N}. The PeTe rules stay in 0-scope/scope.md; your own files were not touched.")
        for c in changes:
            print(f"    {DIM}{SYM['dot']} {c}{N}")
        return
    src = ai_source() or die(AI_MISSING)
    if act == "install":
        d = _ai_target(names[0] if names else None)
        ai_installed_msg(d, ai_install(d, src))
        return
    targets = [d for d, _ in _ai_projects()] if every else [_ai_target(names[0] if names else None)]
    if every and not targets:
        info("No project has PeTe yet: pentrail ai install <project>")
        return
    for d in targets:
        old = _ai_stamp(d).get("version")
        if not old:
            die(f"PeTe is not in {d.name} yet: pentrail ai install {d.name}")
        changes = ai_install(d, src)
        if every:
            ok(f"{d.name:<20} PeTe {old}" + (f" {SYM['next']} {_ai_version(src)}" if old != _ai_version(src) else "")
               + f"  {DIM}{len(changes)} change(s){N}")
        else:
            ai_installed_msg(d, changes, old if old != _ai_version(src) else None)
    if every:
        note = _launcher_note(_launcher_version(), _ai_version(src))
        if note:
            warn(note[1])

# ----------------------------------------------------------------------------- config
def cmd_config(args):
    if not args.key:
        for k, v in load_config().items():
            print(f"{k} = {v}")
        print(f"\n({CONFIG_FILE})"); return
    cfg = dict(load_config())
    if args.value is None:
        print(cfg.get(args.key, "")); return
    if args.key not in DEFAULTS:
        die(f"Unknown key: {args.key}. Known: {', '.join(DEFAULTS)}")
    val = args.value
    if args.key in INT_KEYS:
        try:
            val = int(args.value)
        except ValueError:
            die(f"{args.key} must be an integer (got {args.value!r})")
    if args.key == "scope_guard" and val not in GUARD_MODES:
        die(f"scope_guard is one of: {', '.join(GUARD_MODES)}")
    if args.key in ONOFF_KEYS:
        v = str(val).strip().lower()
        val = "on" if v in ("on", "true", "yes", "1") else "off" if v in ("off", "false", "no", "0") else None
        if val is None:
            die(f"{args.key} is on or off")
    set_config(args.key, val)
    ok(f"{args.key} = {val}  (saved to {CONFIG_FILE})")
# ----------------------------------------------------------------------------- /etc/hosts
HOSTS_FILE = Path(os.environ.get("PENTRAIL_HOSTS_FILE") or "/etc/hosts")   # a test points it elsewhere
_HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?$")

def _hosts_lines():
    try:
        return HOSTS_FILE.read_text().splitlines()
    except OSError as e:
        die(f"Cannot read {HOSTS_FILE}: {e}")

def _ours(line):
    """The project tag of a line pentrail added to the hosts file, else None."""
    m = re.search(r"#\s*pentrail:(\S*)", line)
    return m.group(1) if m else None

def hostfile_add(ip, names, assume_yes=False):
    """Map names to ip in the hosts file, one line per name, tagged '# pentrail:<project>'.
    A name pentrail added before moves to the new ip; a line of yours that has the name is
    only changed after you say yes (you are shown it). Returns the names added."""
    if _ip_obj(ip) is None:
        die(f"Not an IP address: {ip}")
    d = current_dir()
    tag = f"pentrail:{d.name if d else 'manual'}"
    lines, added = _hosts_lines(), []
    for name in names:
        if not _HOSTNAME.match(name):
            warn(f"Not a hostname, skipped: {name}"); continue
        low = name.lower()
        mine = [l for l in lines if _ours(l) is not None and low in (w.lower() for w in l.split("#")[0].split())]
        theirs = [l for l in lines if _ours(l) is None and not l.lstrip().startswith("#")
                  and low in (w.lower() for w in l.split("#")[0].split()[1:])]
        if any(l.split()[0] == ip for l in mine) and not theirs:
            info(f"{name} -> {ip} is there already"); continue
        if theirs:
            print(f"  {DIM}{HOSTS_FILE} has a line of yours with {name}:{N}  {theirs[0]}")
            if not (assume_yes or confirm(f"Take {name} out of that line and point it at {ip}?")):
                warn(f"{name} skipped; it still resolves the old way"); continue
            out = []
            for l in lines:
                if l in theirs:
                    body, _, comment = l.partition("#")
                    words = [w for w in body.split() if w.lower() != low]
                    if len(words) > 1:
                        out.append("\t".join(words) + (f"\t#{comment}" if comment else ""))
                    continue
                out.append(l)
            lines = out
        lines = [l for l in lines if l not in mine]
        lines.append(f"{ip}\t{name}\t# {tag}")
        added.append(name)
    if not added:
        return []
    if _write_hosts(HOSTS_FILE, lines) != 0:     # only claim success after the sudo write works
        warn(f"Could not write {HOSTS_FILE} (sudo failed?) - nothing added")
        return []
    sc = Scope(d, load_state(d)) if d else None
    for name in added:
        verdict = sc.verdict(name) if sc and sc.defined else None
        ok(f"{ip}  {name}" + (f"  {DIM}scope: {VERDICT_TEXT.get(verdict, verdict)}{N}" if verdict else ""))
        log_event("resolve", f"{ip} {name}")
    return added

def hostfile_rm(keys, every=False):
    """Take pentrail's lines for these names or IPs out of the hosts file (no keys: all of this
    project's lines; every: all of pentrail's lines). Lines of yours are never touched."""
    d = current_dir()
    proj = d.name if d else "manual"
    keys = {k.lower() for k in keys}
    lines = _hosts_lines()
    def gone(l):
        tag = _ours(l)
        if tag is None:
            return False
        if keys:
            return bool(keys & {w.lower() for w in l.split("#")[0].split()})
        return every or tag == proj
    drop = [l for l in lines if gone(l)]
    if not drop:
        info("Nothing of pentrail's to remove" + (f" for {', '.join(sorted(keys))}" if keys else "")
             + ("" if keys or every else f" for project {proj} (--all: every project)") + ".")
        return 0
    if _write_hosts(HOSTS_FILE, [l for l in lines if l not in drop]) != 0:
        warn(f"Could not write {HOSTS_FILE} (sudo failed?) - nothing removed")
        return 0
    for l in drop:
        ok(f"removed  {l.split('#')[0].strip()}")
        log_event("resolve", f"removed {' '.join(l.split('#')[0].split())}")
    return len(drop)

def hostfile_list():
    rows = [l for l in _hosts_lines() if _ours(l) is not None]
    if not rows:
        info(f"pentrail has no lines in {HOSTS_FILE} yet:  pentrail hostfile add <ip> <name...>")
        return
    box(f"{HOSTS_FILE} {SYM['dot']} pentrail's lines", [
        f"{l.split()[0]:<16} {' '.join(l.split('#')[0].split()[1:]):<34} {DIM}{_ours(l)}{N}" for l in rows])

HOSTFILE_USAGE = ("Usage: pentrail hostfile [list] | add [ip] <name...> | rm <name|ip...> | clean [--all]"
                  "   (ip defaults to the active box)")

def cmd_hostfile(args):
    """/etc/hosts for the box: add names for an IP, list and remove pentrail's lines."""
    act, rest = (args.action or "list").lower(), list(args.rest or [])
    every = "--all" in rest
    yes = "-y" in rest or "--yes" in rest
    rest = [a for a in rest if a not in ("--all", "-y", "--yes")]
    if act in ("list", "ls", "show"):
        return hostfile_list()
    if act == "add":
        ip = rest.pop(0) if rest and _ip_obj(rest[0]) is not None else current_target()
        if not ip or not rest:
            die(HOSTFILE_USAGE)
        hostfile_add(ip, rest, yes)
        return
    if act in ("rm", "remove", "del"):
        if not rest:
            die(HOSTFILE_USAGE)
        hostfile_rm(rest)
        return
    if act in ("clean", "clear"):
        hostfile_rm([], every)
        return
    if _ip_obj(act) is not None or _HOSTNAME.match(act):     # 'hostfile 10.10.10.5 dc01.htb' = add
        ip = act if _ip_obj(act) is not None else current_target()
        names = rest if _ip_obj(act) is not None else [act] + rest
        if ip and names:
            hostfile_add(ip, names, yes)
            return
    die(HOSTFILE_USAGE)

def cmd_resolve(args):
    """The older name of 'hostfile add' and 'hostfile clean --all'."""
    if args.clean:
        hostfile_rm([], every=True)
        return
    names = list(args.names)
    ip = names.pop(0) if names and _ip_obj(names[0]) is not None else current_target()
    if not ip or not names:
        die("Usage: pentrail resolve [ip] <hostname> [hostname...]  (ip defaults to the active box)"
            "   - or: pentrail hostfile add|rm|list")
    hostfile_add(ip, names)

def _write_hosts(path, lines):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_DIR / "hosts.tmp"
    tmp.write_text("\n".join(lines) + "\n")
    rc = subprocess.run([*([] if os.access(path, os.W_OK) else SUDO), "cp", str(tmp), str(path)]).returncode
    tmp.unlink(missing_ok=True)
    return rc

def cmd_doctor(args):
    """Environment self-check: what is installed, what is missing, and how to fix it."""
    def row(label, present, hint=""):
        mark = f"{G}{SYM['ok']}{N}" if present else f"{R}{SYM['err']}{N}"
        tail = f"  {DIM}{hint}{N}" if hint else ""
        print(f"  {mark} {label}{tail}")

    py = sys.version_info
    print(f"{B}pentrail {VERSION}{N}   Python {py.major}.{py.minor}.{py.micro}   {sys.platform}\n")
    missing = []

    print(f"{B}Core{N} (VPN + capture)")
    for tool, apt in tools_in("core"):
        p = shutil.which(tool)
        if not p: missing.append(tool)
        row(tool, bool(p), p or f"sudo apt install {apt}")

    print(f"\n{B}Screenshots and the browser{N}")
    exe = browser_exe()
    row("firefox (pentrail browser)", bool(exe), exe or "sudo apt install firefox-esr")
    font = term_font(False)
    row("console font (PNG)", bool(font), f"Terminus {font[0]}x{font[1]}, from console-setup" if font
        else "sudo apt install console-setup-linux   (without it: SVG and text only, or termshot)")
    if not font:
        r = CFG.get("termshot_cmd", "termshot")
        p = shutil.which(r)
        row(r, bool(p), p or TOOL_NOTES["termshot"])

    print(f"\n{B}Enumeration{N} (suggested by 'next'; install what you use)")
    for tool, apt in tools_in("enum"):
        p = shutil.which(tool)
        if not p: missing.append(tool)
        row(tool, bool(p), p or (f"sudo apt install {apt}" if apt else ""))

    print(f"\n{B}Launcher{N}")
    exe = shutil.which("pentrail")
    if not exe:
        row("pentrail on your PATH", False, "not there: 'pentrail setup' installs it")
    elif Path(exe).resolve() == Path(__file__).resolve():
        row(f"pentrail on your PATH: {exe}", True, "this one")
    else:
        v = _launcher_version()
        fresh = _vtuple(v) >= _vtuple(VERSION)
        row(f"pentrail on your PATH: {exe} ({v})", fresh,
            "" if fresh else f"older than this pentrail ({VERSION}): pentrail update, or setup from the checkout")

    print(f"\n{B}Config & paths{N}")
    row(f"config file: {CONFIG_FILE}", CONFIG_FILE.exists(),
        "" if CONFIG_FILE.exists() else "created on first 'config' set")
    for key in ("base_dir", "vpn_dir"):
        dp = Path(CFG[key])
        row(f"{key}: {dp}", dp.is_dir(), "" if dp.is_dir() else "created on first use")
    vd = Path(CFG["vpn_dir"])
    n_ovpn = len(list(vd.glob("*.ovpn"))) if vd.is_dir() else 0
    row(f".ovpn files in vpn_dir: {n_ovpn}", n_ovpn > 0,
        "" if n_ovpn else "put your VPN configs there, or pass a path to 'up'")
    wl = Path(os.path.expanduser(CFG["wordlist"]))
    if wl.exists():
        row(f"wordlist: {wl}", True)
    else:
        alts = find_wordlists(limit=1)
        hint = (f"missing; found {alts[0]} - 'pentrail setup' picks one" if alts
                else "missing; 'sudo apt install seclists' or 'pentrail config wordlist <path>'")
        row(f"wordlist: {wl}", False, hint)
    row(f"web_tool: {CFG['web_tool']}", bool(shutil.which(CFG["web_tool"])),
        "" if shutil.which(CFG["web_tool"]) else "install it or 'pentrail config web_tool <other>'")
    print(f"  {DIM}redact list: {len(load_redacts())} secret(s){N}")

    print(f"\n{B}AI layer{N} (optional: PeTe for Claude Code; pentrail works without it)")
    src = ai_source()
    row(f"PeTe {_ai_version(src)}: {_tilde(src)}" if src else "PeTe", bool(src),
        "" if src else "not on this machine; 'pentrail setup' copies it (step 5)")
    cc = shutil.which("claude")
    row(f"claude: {cc}" if cc else "claude (Claude Code)", bool(cc), "" if cc else "https://code.claude.com")
    d = current_dir()
    if d:
        print(f"  {DIM}active project: {d.name}{N}")
    if missing:
        print(f"\n{Y}{SYM['warn']}{N} {len(missing)} tool(s) missing: {', '.join(missing)}")
        info("Install them automatically with:  pentrail setup")
    if os.geteuid() == 0 and os.environ.get("SUDO_USER"):
        warn("Running under sudo; run pentrail as your normal user.")

# ----------------------------------------------------------------------------- setup / install
def _pkg_manager():
    """The system package manager and a builder for its non-interactive install
    command, as (name, build(pkgs)->argv). None if we don't recognise one."""
    if shutil.which("apt-get"):
        return "apt-get", lambda pkgs: [*SUDO, "apt-get", "install", "-y", *pkgs]
    if shutil.which("apt"):
        return "apt", lambda pkgs: [*SUDO, "apt", "install", "-y", *pkgs]
    return None, None

def _git_root(start):
    """The top of the git work tree containing 'start', or None."""
    try:
        out = subprocess.run(["git", "-C", str(start), "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, timeout=5)
        if out.returncode == 0 and out.stdout.strip():
            return Path(out.stdout.strip())
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None

def _file_version(path):
    """Read the VERSION string straight from a pentrail.py on disk (for old->new)."""
    try:
        m = re.search(r'^VERSION\s*=\s*"([^"]+)"', path.read_text(), re.M)
        return m.group(1) if m else "?"
    except OSError:
        return "?"

def _remember_src_repo(repo):
    """Persist the source checkout so the installed launcher can find it later."""
    try:
        cfg = dict(load_config())
        if cfg.get("src_repo") == str(repo):
            return
        cfg["src_repo"] = str(repo)
        save_config({k: cfg.get(k, DEFAULTS[k]) for k in DEFAULTS})
    except OSError:
        pass

def _step(title):
    """A section header for setup and uninstall:  ── 1. Launcher ──────────"""
    h = _u("─", "-")
    print(f"{B}{h * 2}{N} {BOLD}{title}{N} {B}{h * max(4, 60 - _vlen(title))}{N}")

def _same_tree(a, b):
    """True when folder b holds exactly the files of folder a, byte for byte (a stamp aside)."""
    def files(root):
        return {str(f.relative_to(root)): f for f in Path(root).rglob("*")
                if f.is_file() and f.name != ".stamp.json" and "__pycache__" not in f.parts}
    fa, fb = files(a), files(b)
    return fa.keys() == fb.keys() and all(fa[k].read_bytes() == fb[k].read_bytes() for k in fa)

def _ai_share_step(src, ask, dry, verb):
    """Copy (setup) or refresh (update) the AI layer in ~/.local/share/pentrail/ai from a
    checkout's ai/ folder. Projects are left alone. True when PeTe is there afterwards."""
    old, new = ai_share_install(src, dry=True)
    if old == new and _same_tree(src, AI_SHARE):
        ok(f"PeTe {new} is in {_tilde(AI_SHARE)}, up to date")
    elif not ask(f"{verb} PeTe {new} {'to' if verb == 'Copy' else 'in'} {_tilde(AI_SHARE)}"
                 + (f" (now {old})?" if old else "?")):
        info("Skipped; projects keep the PeTe they have.")
        return bool(old)
    elif dry:
        info(f"[dry-run] would copy {src} to {_tilde(AI_SHARE)}")
    else:
        ai_share_install(src)
        ok(f"PeTe {new} is in {_tilde(AI_SHARE)}" + (f" (was {old})" if old and old != new else ""))
    stale = [d.name for d, st in _ai_projects() if _vtuple(st.get("version")) < _vtuple(new)]
    if stale:
        info(f"{len(stale)} project(s) have an older PeTe ({', '.join(stale[:4])}"
             f"{', ...' if len(stale) > 4 else ''}): pentrail ai update --all")
    return True

def _append_shell_helper(assume_yes, dry):
    """Offer to add the pcd() helper to the user's shell rc, idempotently."""
    block = ("\n# >>> pentrail >>>\n"
             "# cd into the active project with $TARGET/$VPN_IP already set\n"
             'pcd() { cd "$(pentrail dir)" && source .env; }\n'
             "# <<< pentrail <<<\n")
    shell = os.path.basename(os.environ.get("SHELL", ""))
    rc = HOME / (".zshrc" if shell == "zsh" else ".bashrc")
    try:
        existing = rc.read_text() if rc.exists() else ""
    except OSError as e:
        warn(f"Could not read {rc}: {e}"); return
    if "# >>> pentrail >>>" in existing or "pentrail dir" in existing:
        ok(f"shell helper already in {rc}"); return
    if not (assume_yes or confirm(f"Add the pcd() helper to {rc}?")):
        info(f"Skipped. Add it yourself later:\n    {block.strip()}")
        return
    if dry:
        info(f"[dry-run] would append pcd() to {rc}"); return
    try:
        with rc.open("a") as fh:
            fh.write(block)
        ok(f"Added pcd() to {rc}  (open a new shell, then: pcd)")
    except OSError as e:
        warn(f"Could not write {rc}: {e}")

def cmd_setup(args):
    """Guided install: put pentrail on PATH, install missing tools, set vpn_dir and
    offer the shell helper. Uses sudo only for the steps that need it (install, apt)."""
    dry = args.dry_run
    yes = args.yes
    def ask(m):
        if yes:
            print(f"{Y}{SYM['ask']}{N} {m} [y/N] y"); return True
        return confirm(m)
    def run(cmd):
        info("$ " + " ".join(cmd))
        if dry:
            return 0
        try:
            return subprocess.call(cmd)
        except OSError as e:
            err(f"could not run {cmd[0]}: {e}"); return 1
    def opt(key, m):
        """An option that stays off until you turn it on: asked only when you are there."""
        if cfg_on(key):
            ok(f"{key} is on  {DIM}(pentrail config {key} off turns it off){N}")
        elif yes or dry:
            print(f"  {DIM}{key} stays off; turn it on with: pentrail config {key} on{N}")
        elif confirm(m):
            set_config(key, "on"); ok(f"{key} = on")
        else:
            print(f"  {DIM}{key} stays off; later: pentrail config {key} on{N}")

    print_banner()
    print(f"\n{DIM}Guided setup. Nothing is installed without asking"
          f"{' (dry run: nothing will change)' if dry else ''}.{N}\n")
    if os.geteuid() == 0 and os.environ.get("SUDO_USER"):
        warn("Run setup as your normal user, not with sudo; it calls sudo itself "
             "only for the install and apt steps.")

    # 1. Put pentrail on PATH ------------------------------------------------
    if not args.no_launcher:
        _step("1. Launcher")
        print(f"  {DIM}Copies this script to /usr/local/bin so you can run 'pentrail' from any")
        print(f"  directory instead of 'python3 pentrail.py'. Needs sudo once to write there.{N}")
        target = Path("/usr/local/bin/pentrail")
        src = Path(__file__).resolve()
        if src == target.resolve() and target.exists():
            ok(f"pentrail already installed at {target}")
        elif not ask(f"Install {src.name} to {target} (sudo)?"):
            info("Skipped the launcher.")
        else:
            rc = run([*SUDO, "install", "-m", "755", str(src), str(target)])
            if rc == 0 and not dry:
                ok(f"Installed. Run it from anywhere: {B}pentrail{N}")
                repo = _git_root(src.parent)
                if repo:
                    _remember_src_repo(repo)
                    ok(f"source repo remembered for 'pentrail update': {repo}")
                if not shutil.which("pentrail"):
                    warn(f"{target.parent} is not on your $PATH; add it to use 'pentrail'.")
            elif rc:
                warn("install failed; see the error above.")
        print()

    # 2. Install missing tools ----------------------------------------------
    if not args.no_tools:
        _step("2. Tools")
        print(f"  {DIM}Core tools (openvpn, ip, ping, script) are what pentrail itself needs for")
        print(f"  the VPN and capture. Enumeration tools (nmap, ffuf, smbclient, ...) are what")
        print(f"  'pentrail next' suggests - install the ones you use. Installed via apt, with")
        print(f"  sudo. Pass --core-only to skip the enumeration set.{N}")
        groups = ["core"] if args.core_only else ["core", "enum"]
        mgr, build = _pkg_manager()
        for group in groups:
            wanted = tools_in(group)
            missing = [(c, apt) for c, apt in wanted if not shutil.which(c)]
            have = len(wanted) - len(missing)
            label = "core" if group == "core" else "enumeration"
            if not missing:
                ok(f"all {len(wanted)} {label} tools present"); continue
            names = ", ".join(c for c, _ in missing)
            pkgs = sorted({apt for _, apt in missing if apt})
            noapt = [c for c, apt in missing if not apt]
            print(f"  {Y}missing {label}{N} ({have}/{len(wanted)} present): {names}")
            if not pkgs:
                info("nothing here is installable from apt; see notes below.")
            elif not mgr:
                warn("No apt/apt-get found. Install with your package manager:")
                print(f"    {', '.join(pkgs)}")
            elif ask(f"Install {len(pkgs)} package(s) with {mgr}?  ({' '.join(pkgs)})"):
                run(build(pkgs))
            else:
                info("Skipped.")
            for c in noapt:
                note = TOOL_NOTES.get(c)
                if note:
                    print(f"    {DIM}{c}: {note}{N}")
        # Optional extras (not on apt) - point to them, do not install.
        for c, _apt in tools_in("extra"):
            if not shutil.which(c) and TOOL_NOTES.get(c):
                print(f"  {DIM}optional {c}: {TOOL_NOTES[c]}{N}")
        print()

    # 3. Config: where your .ovpn files live --------------------------------
    _step("3. Config")
    print(f"  {DIM}vpn_dir is the folder pentrail looks in for your .ovpn files. wordlist is")
    print(f"  the directory list 'pentrail next' uses for web brute-forcing. Config is saved")
    print(f"  to {CONFIG_FILE}.{N}")
    cfg = dict(load_config())
    cur_vpn = cfg.get("vpn_dir", DEFAULTS["vpn_dir"])
    new_vpn = args.vpn_dir
    if new_vpn is None and not yes:
        try:
            ans = input(f"{Y}{SYM['ask']}{N} vpn_dir (where your .ovpn files live) [{cur_vpn}]: ").strip()
        except EOFError:
            ans = ""
        new_vpn = ans or None
    if new_vpn:
        new_vpn = os.path.expanduser(new_vpn)
        if not dry:
            cfg["vpn_dir"] = new_vpn
            save_config({k: cfg.get(k, DEFAULTS[k]) for k in DEFAULTS})
        ok(f"vpn_dir = {new_vpn}")
    else:
        info(f"vpn_dir unchanged ({cur_vpn})")
    for key in ("vpn_dir", "base_dir"):
        dp = Path(os.path.expanduser(cfg.get(key, DEFAULTS[key])))
        if dry:
            info(f"[dry-run] would ensure {key} {dp} exists")
        else:
            try:
                dp.mkdir(parents=True, exist_ok=True)
                ok(f"{key} ready: {dp}")
            except OSError as e:
                warn(f"could not create {key} {dp}: {e}")

    # wordlist: keep the configured one if present, else find one on the machine
    wl = Path(os.path.expanduser(cfg.get("wordlist", DEFAULTS["wordlist"])))
    if wl.exists():
        ok(f"wordlist present: {wl}")
    else:
        found = find_wordlists()
        if not found:
            info(f"wordlist not found ({wl}).")
            print(f"    {DIM}install SecLists ('sudo apt install seclists') or set one by hand:")
            print(f"    pentrail config wordlist <path>{N}")
        else:
            print(f"  {Y}configured wordlist missing{N}; found {len(found)} on this machine"
                  f" (best first):")
            for i, f in enumerate(found, 1):
                print(f"    {i:>2}) {f}")
            choice = found[0]
            if not yes:
                try:
                    ans = input(f"{Y}{SYM['ask']}{N} use which? [1-{len(found)}, Enter={B}1{N}, s=skip] ").strip().lower()
                except EOFError:
                    ans = ""
                if ans in ("s", "skip"):
                    choice = None
                elif ans:
                    if ans.isdecimal() and 1 <= int(ans) <= len(found):
                        choice = found[int(ans) - 1]
                    else:
                        warn("not a valid choice; leaving wordlist unchanged"); choice = None
            if choice is None:
                info("wordlist unchanged.")
            elif dry:
                info(f"[dry-run] would set wordlist = {choice}")
            else:
                cfg["wordlist"] = str(choice)
                save_config({k: cfg.get(k, DEFAULTS[k]) for k in DEFAULTS})
                ok(f"wordlist = {choice}")
    CFG.update(load_config())
    print(f"  {DIM}auto_shot: in a capture, every command that finds something (a port, a path, a")
    print(f"  lead) is kept as evidence, its command line and output, without any AI.{N}")
    opt("auto_shot", "Keep a screenshot of every command that finds something (auto_shot)?")
    print()

    # About the VPN ----------------------------------------------------------
    _step("About the VPN")
    print(f"  {DIM}pentrail connects with 'pentrail up' / 'pentrail new', not here. openvpn runs")
    print(f"  as root (sudo, for the tun device and routes) and as a background daemon, so it")
    print(f"  stays up after you close the terminal or exit pentrail - you do not need a")
    print(f"  separate terminal for it. 'pentrail down' stops it; run 'pentrail watch' in its")
    print(f"  own terminal if you want it auto-restarted when it drops.{N}")
    print()

    # 4. Shell helper --------------------------------------------------------
    if not args.no_shell:
        _step("4. Shell helper")
        print(f"  {DIM}Adds a pcd() function to your shell so one word jumps into the active")
        print(f"  project with $TARGET/$VPN_IP set. cd must happen in your own shell, so it")
        print(f"  cannot be a pentrail command. Added once; safe to re-run.{N}")
        _append_shell_helper(yes, dry)
        print()

    # 5. The AI layer --------------------------------------------------------
    pete = False
    if not args.no_ai:
        _step("5. AI layer for Claude Code (optional)")
        print(f"  {DIM}PeTe is pentrail's assistant for Claude Code: a master prompt, skills for scoping,")
        print(f"  recon, enumeration, triage and reporting, and hooks that keep it in scope. This copies")
        print(f"  it to {_tilde(AI_SHARE)}; a project gets it only with 'pentrail ai install'")
        print(f"  or 'pentrail new --ai'. pentrail works the same without it.{N}")
        src = _ai_checkout()
        if not src:
            info("No pentrail checkout with an ai/ folder found: run setup from your clone to add PeTe.")
        elif _ai_share_step(src, ask, dry, "Copy"):
            pete = True
            opt("ai_auto", "Put PeTe into every new project (ai_auto, same as 'new --ai')?")
            note = _launcher_note(_launcher_version(), _ai_version(src))
            if note and not dry:
                warn(note[1])
        print()

    # Done -------------------------------------------------------------------
    _step("Next")
    _cmd("pentrail doctor", "re-check the environment")
    _cmd("pentrail new box1 10.10.10.5", "start your first project")
    if pete:
        _cmd("pentrail new box1 10.10.10.5 --ai", "... with PeTe, then: cd into it && claude")
    print(f"  {DIM}tip: pentrail config default_vpn <file.ovpn> skips the VPN picker{N}")

def cmd_update(args):
    """Update pentrail in place: git pull the source checkout and reinstall the
    launcher so the new version is the one that runs. Finds the repo from where it
    runs, or from config['src_repo'] (recorded by setup)."""
    dry = args.dry_run
    yes = args.yes
    def ask(m):
        if yes:
            print(f"{Y}{SYM['ask']}{N} {m} [y/N] y"); return True
        return confirm(m)
    def run(cmd):
        info("$ " + " ".join(cmd))
        if dry:
            return 0
        try:
            return subprocess.call(cmd)
        except OSError as e:
            err(f"could not run {cmd[0]}: {e}"); return 1

    # Locate the source checkout. Try, in order: the tree this script runs from
    # (python3 pentrail.py update), the directory you're standing in (running the
    # installed launcher from inside your clone), then the repo setup remembered.
    # The first candidate that is a git checkout containing pentrail.py wins.
    cands = [Path(__file__).resolve().parent, Path.cwd()]
    if CFG.get("src_repo"):
        cands.append(Path(os.path.expanduser(CFG["src_repo"])))
    repo = None
    for c in cands:
        root = _git_root(c)
        if root and (root / "pentrail.py").is_file():
            repo = root
            break
    if not repo:
        die("Don't know where pentrail's source repo is. cd into your pentrail git "
            "checkout and run 'pentrail update' there, or point to it:  "
            "pentrail config src_repo <path>")
    src = repo / "pentrail.py"
    if not dry:
        _remember_src_repo(repo)   # keep it so the installed launcher finds it next time

    git = ["git", "-C", str(repo)]
    cur_branch = subprocess.run([*git, "rev-parse", "--abbrev-ref", "HEAD"],
                                capture_output=True, text=True).stdout.strip() or "?"
    old = _file_version(src)
    print(f"{B}pentrail update{N}   repo {repo}   branch {cur_branch}   version {old}\n")

    # 1. Pull ----------------------------------------------------------------
    if args.branch and args.branch != cur_branch:
        if not ask(f"Switch branch {cur_branch} -> {args.branch}?"):
            info("Keeping the current branch.")
        elif run([*git, "checkout", args.branch]) == 0:
            cur_branch = args.branch
    if not ask(f"git pull origin {cur_branch}?"):
        info("Aborted; nothing pulled."); return
    for attempt in range(4):
        rc = run([*git, "pull", "--ff-only", "origin", cur_branch])
        if rc == 0 or dry:
            break
        if attempt < 3:
            wait = 2 ** (attempt + 1)
            warn(f"pull failed; retrying in {wait}s ({attempt + 1}/3)")
            time.sleep(wait)
    else:
        die("git pull failed. If the branch has diverged, resolve it by hand "
            "(e.g. 'git -C <repo> status') and re-run. Nothing was reinstalled.")

    new = _file_version(src)
    if not dry and new == old:
        ok(f"Already up to date (version {new}).")
    elif not dry:
        ok(f"Pulled: version {old} -> {new}.")

    # 2. The AI layer: refresh the copy setup made, if you have one ------------
    if _ai_ok(repo / "ai") and _ai_ok(AI_SHARE):
        _ai_share_step(repo / "ai", ask, dry, "Refresh")

    # 3. Reinstall the launcher ---------------------------------------------
    if args.no_install:
        info("Skipped reinstall (--no-install)."); return
    target = Path("/usr/local/bin/pentrail")
    installed = target.exists()
    if not installed and not shutil.which("pentrail"):
        info("pentrail is not installed to a bin dir; run 'pentrail setup' to install it.")
        return
    dest = target if installed else Path(shutil.which("pentrail"))
    if src.resolve() == dest.resolve():
        ok("Running straight from the repo; nothing to reinstall."); return
    if not ask(f"Reinstall {src} to {dest} (sudo)?"):
        info("Skipped the reinstall; the pulled code is in the repo but not on $PATH yet.")
        return
    if run([*SUDO, "install", "-m", "755", str(src), str(dest)]) == 0 and not dry:
        ok(f"Reinstalled {dest}. 'pentrail version' should now show {new}.")

def _remove_shell_helper(assume_yes, dry):
    """Remove the pcd() helper block from the shell rc files (undo setup)."""
    block_re = re.compile(r"\n?# >>> pentrail >>>.*?# <<< pentrail <<<\n?", re.S)
    found = False
    for rc in (HOME / ".zshrc", HOME / ".bashrc"):
        try:
            text = rc.read_text() if rc.exists() else ""
        except OSError as e:
            warn(f"Could not read {rc}: {e}"); continue
        if "# >>> pentrail >>>" not in text:
            continue
        found = True
        if not (assume_yes or confirm(f"Remove the pcd() helper from {rc}?")):
            info(f"Left {rc} unchanged."); continue
        if dry:
            info(f"[dry-run] would remove pcd() from {rc}"); continue
        try:
            rc.write_text(block_re.sub("\n", text))
            ok(f"Removed pcd() from {rc}  (open a new shell for it to take effect)")
        except OSError as e:
            warn(f"could not write {rc}: {e}")
    if not found:
        info("No pcd() helper found in your shell rc.")

def cmd_uninstall(args):
    """Undo 'pentrail setup': remove the /usr/local/bin launcher, the pcd shell helper
    and the AI layer's copy in ~/.local/share/pentrail; with --config also remove config
    + VPN state. Your pentest projects are never deleted (nor PeTe in them). Uses sudo
    only to remove the launcher."""
    dry = args.dry_run
    yes = args.yes
    def ask(m):
        if yes:
            print(f"{Y}{SYM['ask']}{N} {m} [y/N] y"); return True
        return confirm(m)
    def run(cmd):
        info("$ " + " ".join(cmd))
        if dry:
            return 0
        try:
            return subprocess.call(cmd)
        except OSError as e:
            err(f"could not run {cmd[0]}: {e}"); return 1

    print_banner()
    print(f"\n{DIM}Removes the launcher, the shell helper and the AI layer's copy. Your pentest projects are never "
          f"deleted.{' (dry run: nothing will change)' if dry else ''}{N}\n")

    # 0. A running VPN is a root daemon that would be orphaned once the launcher is
    #    gone (no 'pentrail down' left to stop it), so offer to stop it first.
    if vpn_running():
        warn("The VPN is still connected (a root openvpn daemon).")
        if ask("Stop it now before removing pentrail?"):
            if not dry:
                vpn_down()
            else:
                info("[dry-run] would run 'pentrail down'")

    # 1. Launcher ------------------------------------------------------------
    _step("1. Launcher")
    target = Path("/usr/local/bin/pentrail")
    paths = []
    def consider(p):
        # Skip a source checkout (pentrail.py inside a git repo) so we never rm the
        # repo file - only installed launchers. Removing the launcher you're running
        # is fine on Linux (the inode lives until the process exits).
        if p in paths or (p.name == "pentrail.py" and _git_root(p.parent)):
            return
        if p.exists() or p.is_symlink():
            paths.append(p)
    if args.no_launcher:
        info("Kept the launcher (--no-launcher).")
    else:
        consider(target)
        w = shutil.which("pentrail")
        if w:
            consider(Path(w))
        if not paths:
            info("No installed launcher found (nothing in /usr/local/bin or on $PATH).")
    for p in paths:
        if ask(f"Remove {p} (sudo)?") and run([*SUDO, "rm", "-f", str(p)]) == 0 and not dry:
            ok(f"Removed {p}")
    if not args.no_launcher and CACHE_DIR.is_dir():   # the compiled pentrail: rebuilt by the next run
        if dry:
            info(f"[dry-run] would delete the compiled cache {_tilde(CACHE_DIR)}")
        else:
            shutil.rmtree(CACHE_DIR, ignore_errors=True)
            ok(f"Removed the compiled cache {_tilde(CACHE_DIR)}")

    # 2. Shell helper --------------------------------------------------------
    print(); _step("2. Shell helper")
    _remove_shell_helper(yes, dry)

    # 3. The AI layer's copy (never the projects that have it) --------------
    print(); _step("3. AI layer")
    if not (AI_SHARE.exists() or AI_SHARE.is_symlink()):
        info(f"No copy of the AI layer in {_tilde(AI_SHARE)}.")
    elif ask(f"Remove PeTe's copy in {_tilde(AI_SHARE)}?"):
        if dry:
            info(f"[dry-run] would delete {_tilde(AI_SHARE)}")
        else:
            ai_share_remove(); ok(f"Removed {_tilde(AI_SHARE)}")
    have = _ai_projects()
    if have:
        print(f"  {DIM}PeTe stays in {len(have)} project(s): {', '.join(d.name for d, _ in have[:6])}"
              f"{', ...' if len(have) > 6 else ''}. Its hooks run 'pentrail', so without it PeTe's commands")
        print(f"  are blocked there. 'pentrail ai remove <project>' takes it out of one.{N}")

    # 4. Settings & VPN state (opt-in) --------------------------------------
    print(); _step("4. Settings & VPN state")
    cfgdir, statedir = CONFIG_FILE.parent, STATE_DIR
    if args.config:
        for p in (cfgdir, statedir):
            if not p.is_dir():
                continue
            if ask(f"Delete {p}?"):
                if dry:
                    info(f"[dry-run] would delete {p}")
                else:
                    shutil.rmtree(p, ignore_errors=True); ok(f"Deleted {p}")
    else:
        info(f"Kept config ({cfgdir}) and VPN state ({statedir}).")
        print(f"  {DIM}pass --config to remove those too (your redact list lives there).{N}")

    # 4. Projects are never auto-deleted ------------------------------------
    base = Path(CFG["base_dir"])
    print(); _step("Your work is safe")
    print(f"  {DIM}pentest projects in {base} were NOT touched - delete them yourself if "
          f"you want them gone.{N}")
    if not dry:
        ok("pentrail uninstalled.")


# ----------------------------------------------------------------------------- help guide
HELP_SECTIONS = [
    ("EVERY DAY  (these five carry a whole box)", [
        ("new <name> [target...]", "Start a project: phase folders, docs, scope. With an IP it asks",
                            "for the VPN and /etc/hosts names; domains only (bug bounty): neither."),
        ("capture [phase] [--warn]", "Record your shell: every command with its time, the scope guard,",
                            "and what the output shows goes into the phase docs."),
        ("next [host]",     "Per open port what ran against it, and the scans still missing",
                            "(full TCP, -sV, UDP, vhosts). --steps: standard steps as commands."),
        ("finding <id|title>", "Turn a confirmed lead into a finding file for the report."),
        ("report [--html|--pdf]", "Fill 5-report/report.md from your docs and findings; export it."),
    ]),
    ("PROJECT", [
        ("resume [name]",   "Come back: switch, reconnect the VPN, recap where you were."),
        ("use <name>",      "Switch project without touching the VPN."),
        ("list",            "All projects; '*' marks the current one."),
        ("target <host>",   "Set the active box (IP or hostname); $TARGET follows."),
        ("phase [name]",    "Show or set the phase: scope enum foothold privesc lateral report."),
        ("docs",            "List the working docs and refresh their auto blocks."),
        ("dir",             "Print the project path: cd \"$(pentrail dir)\"."),
    ]),
    ("SCOPE", [
        ("scope",           "Show the scope from 0-scope/scope.md and the guard mode."),
        ("scope add|out <asset...>", "Add to In scope / Out of scope (IP, range, domain, *.domain, URL)."),
        ("scope check <host|cmd>", "Is this in scope? Works on a whole command line too.",
                            "Exit 0 in, 3 out / not in scope / conflict, 2 no host, 4 no scope; --json."),
        ("scope resolve",   "Look up the names pentrail knows; names in your ranges join the",
                            "scope, contradictions (out-of-scope name in a range) are listed."),
        ("scope guard strict|warn|off", "strict stops out-of-scope commands, warn only reports them",
                            "(logged). Outside a capture: the setting; inside: this capture only."),
        ("panic [-m why]",  "Kill switch: stop in-flight commands, bring the VPN down and halt.",
                            "Every target command and all of PeTe refuse until: panic --clear."),
        ("gate <rule> <off|ask|allow>", "Tester's switch: open a PeTe rule (exploitation, creds, ...).",
                            "off = deny. Brute force, spraying, DoS, mitm, cracking stay deny."),
    ]),
    ("WHAT YOU FOUND", [
        ("hosts [host]",    "Hosts with their ports; one host shows ports, web, names, leads.",
                            "--json: the same as JSON, without credentials."),
        ("names [--plain]", "Hostnames and subdomains seen in scope (--plain: one per line)."),
        ("vector(s) [type]", "Leads, sorted by status. vector add | <status> <id> | rm <id>."),
        ("cred(s)",         "Credentials: cred add <user:secret> | users | hashes | export."),
        ("flag <name> <value>", "Record a flag (user/root also marks the box owned)."),
        ("shot [-l label] <cmd>", "Run a command and keep a screenshot + text as evidence.",
                            "-q: print only 'Saved:' + what was new, exit with the tool's code;",
                            "--by <name> (or $PENTRAIL_ACTOR): who ran it; --why: what for;",
                            "-T <id>: tag a MITRE ATT&CK technique (see 'techniques')."),
        ("shot --last [lines]", "During a capture: screenshot what you just ran."),
        ("browser [url]",   "A browser for in-scope login: blocks the rest, keeps tokens, paths",
                            "and screenshots; then shot -- curl -H 'Authorization: Bearer {{jwt}}' ..."),
        ("ingest <file>",   "Read a saved tool output (nmap -oN/-oX, ffuf, gobuster, ...)."),
        ("note [-t host] <text>", "A quick note on the active box (or another host); in notes.md",
                            "and enum.md. Hosts, #3, F01 and N2 in the text become links."),
        ("notes [host]",    "List notes (one host: its own and those that mention it);",
                            "notes edit <N> \"<text>\" / notes rm <N>."),
        ("log [n]",         "The logbook: everything that happened, with times."),
        ("repo scan <path>", "Scan a local repo/folder: inventory, deps, TODO/FIXME, masked",
                            "secrets and improvements -> repo/<name>.md. repo list | repo report."),
    ]),
    ("PLAN & RUN  (without AI)", [
        ("round [host] [--go]", "Run the not-yet-done steps of 'next' for a host, each through",
                            "'shot', on your go. --skip 3,5 leaves steps out."),
        ("step add <port|web> \"<cmd>\"", "Your own steps for a port/service/web (with {t} {url} {name} {p}):",
                            "they join next --steps, PeTe's plan and 'round'. step | step rm S1."),
        ("objective(s)",    "The engagement's goals (OPPLAN): add | <active|blocked|met> <id> | rm.",
                            "met/blocked carry evidence or a reason; show in the report and graph."),
    ]),
    ("TRACE  (what ran, by you or an AI assistant)", [
        ("seen <host> <tool|script|text>", "Already run against that host (or running now)? Exit 0 with the",
                            "commands, 1 if not. ffuf/feroxbuster/gobuster/... count as one tool."),
        ("trace [-H host] [-t tool]", "What ran per host: time, phase, who, capture/shot/ingest, output",
                            "file, why, and what runs right now. --by pete|you, --json."),
        ("runs [-v]",       "Rounds (yours and PeTe's) and captures, newest first: what ran",
                            "together and how it went. -v: each step or command."),
        ("show <id> [-n lines]", "The recorded output of one command, from its command line on."),
        ("runbook [-H host] [--by who]", "What ran, as a script that runs it again through 'shot':",
                            "a retest, or PeTe's round once more. --ids, --phase, -o file."),
        ("graph [--format f] [-o file]", "The record as a graph (hosts, services, leads, findings,",
                            "creds, pivots) for Neo4j/BloodHound/Gephi: json, graphml or cypher."),
        ("techniques",      "MITRE ATT&CK coverage: techniques you tagged on shots (shot -T),",
                            "by tactic, with the commands that exercised each. --json."),
    ]),
    ("PeTe  (optional: the AI layer for Claude Code; 'pete' and 'ai' are the same command)", [
        ("pete",            "PeTe in the active project: installed or not, and what to do next."),
        ("new <name> <target> --ai", "A new project with PeTe in it (config ai_auto on: always)."),
        ("pete install [project]", "Put PeTe into a project: CLAUDE.md, skills, settings, hooks,",
                            "the PeTe rules in scope.md. Safe to run again; your files are kept."),
        ("pete status [project|--all]", "Installed or not, which version, what is missing or newer."),
        ("pete update [project|--all]", "Bring PeTe in a project (or all of them) to the version you have."),
        ("pete remove [project]", "Take out what pete install put in; the PeTe rules stay in scope.md."),
        ("pete brief",      "The session brief PeTe reads when a Claude Code session starts."),
        ("trace --by pete", "What PeTe ran, each with its why; runbook --by pete runs it again."),
        ("ai hook <event>", "Run by Claude Code: the guardrail before every command PeTe runs",
                            "(pretooluse) and the brief at the start (sessionstart)."),
        ("ai statusline",   "Run by Claude Code: the status line (project, box, leads, guard)."),
    ]),
    ("HOSTS & MOVEMENT", [
        ("host add|own|rm <ip>", "Track a host, mark it owned, or stop tracking it."),
        ("pivot <from> <to> [--via note]", "Log movement between hosts (shown in lateral.md)."),
    ]),
    ("VPN", [
        ("up [file.ovpn] / down / restart", "Connect (root daemon, persists), disconnect, reconnect."),
        ("status / check [ip]", "VPN + project state / diagnose with a fix per problem."),
        ("watch [seconds]", "Auto-restart the VPN when it hangs (own terminal)."),
    ]),
    ("SETTINGS & INSTALL", [
        ("set <key> <value>", "Project facts (domain, dc-ip, url, ...); 'set' lists them."),
        ("focus <text>",    "What you are on right now (home screen)."),
        ("redact add <value>", "Your OWN secrets, scrubbed from every capture (hashes only)."),
        ("hostfile add [ip] <name...>", "Names for a box in /etc/hosts; hostfile lists pentrail's lines,",
                            "hostfile rm <name|ip> / clean [--all] takes them out again."),
        ("config [key] [value]", "Settings: base_dir, vpn_dir, scope_guard, author, auto_shot, ai_auto, ..."),
        ("doctor / setup / update / uninstall", "Check, install, update or remove pentrail."),
        ("version",         "Print the version."),
    ]),
]
FLOW = [
    "pentrail new box1 10.10.10.5", 'cd "$(pentrail dir)" && source .env',
    "pentrail capture recon            # scans in here are read and checked against scope",
    "pentrail next                     # per port: what you ran, what is untouched",
    "pentrail finding 3                # a confirmed lead becomes 5-report/findings/F01-...md",
    "pentrail report --html            # 5-report/report.md (+ .html to print as PDF)",
]
BANNER = r"""
                 _             _ _
  _ __  ___ _ _ | |_ _ _ __ _(_) |
 | '_ \/ -_) ' \|  _| '_/ _` | | |
 | .__/\___|_||_|\__|_| \__,_|_|_|
 |_|   the pentest logbook  v%s
""".strip("\n")

# The same name in box-drawing letters, with a trail leading to the version.
LOGO = ("┌─┐┌─┐┌┐┌┌┬┐┬─┐┌─┐┬┬  ", "├─┘├┤ │││ │ ├┬┘├─┤││  ", "┴  └─┘┘└┘ ┴ ┴└─┴ ┴┴┴─┘")

def print_banner():
    if not _UTF:
        print(f"{B}{BANNER % VERSION}{N}")
        return
    tail = ("", f"   {DIM}the pentest logbook{N}", f"  {B}·  ·  ·  ·  ·  ·{N} {G}▸ v{VERSION}{N}")
    print()
    for row, t in zip(LOGO, tail):
        print(f"   {C}{BOLD}{row}{N}{t}")

# PeTe, the AI layer's assistant, for the pentrail ai commands.
PETE_FACE = (("      ┬", "      |"), ("   ╭──┴──╮", "   .--+--."), ("   │ ◕ ◕ │", "   | o o |"),
             ("   │  ▿  │", "   |  v  |"), ("   ╰─┬─┬─╯", "   '-+-+-'"))

def print_pete(*lines):
    """PeTe's face, with up to three lines of text beside it."""
    text = ("", "", *lines, "", "", "")
    for (fancy, plain), t in zip(PETE_FACE, text):
        print(f"{M}{_u(fancy, plain):<10}{N}" + (f"   {t}" if t else ""))

def _cmd(c, text):
    print(f"  {G}{c:<34}{N}{text}")

DETAILS = {
    "resume": ("Come back to a project after a break, reboot or dropped VPN.",
        "pentrail resume [name|path]",
        ["No name = the project you touched most recently. Switches to it, reconnects",
         " the VPN if it is down, and prints a recap: target, hosts (and how many owned),",
         " open attack vectors, the ones you marked 'working', and the last logbook lines.",
         "Nothing is ever lost: every command already writes to disk as it runs."],
        "pentrail resume          # or: pentrail resume blackfield"),
    "status": ("See the VPN and the project at a glance: halted or not, gates, what runs now.",
        "pentrail status",
        ["The VPN (interface, your IP, gateway) and the active project's card: target, phase,",
         " scope and guard, the PeTe rule gates, what runs right now, what was found, the leads",
         " and the last logbook lines.",
         "While pentrail is halted (pentrail panic) the card opens with HALTED: since when, by",
         " whom, the reason, and how to resume. 'gates' shows the exploitation gate, how many",
         " other raisable rules are ask, and any that are allow. 'now' is the oldest command in",
         " flight (yours, PeTe's or your capture's), who runs it and since when; trace lists all."],
        "pentrail status"),
    "check": ("Find out why the connection or the target is not working.",
        "pentrail check [ip]",
        ["Runs through: duplicate openvpn processes, a tun IP, your internet, the VPN",
         " gateway, whether the route to the target really goes through the tunnel, ping,",
         " and MTU. Then it reads the openvpn log for known errors.",
         "Outcome: a line per check (ok / problem) and a concrete fix for each problem,",
         " e.g. 'duplicate connection -> pentrail restart'. Reads only; changes nothing."],
        "pentrail check 10.10.10.192"),
    "watch": ("Keep the VPN alive hands-off so a dead tunnel never costs you progress.",
        "pentrail watch [seconds]        (default 30; Ctrl+C to stop)",
        ["Leave it running in its own terminal. Every <seconds> it checks that openvpn",
         " is alive, tun has an IP, and the VPN gateway answers a ping. Three failed",
         " checks in a row and it runs 'pentrail restart' for you and logs it.",
         "Outcome: you stop losing progress to a hung VPN; each auto-restart adds a",
         " 'vpn auto-restarted' line to the logbook. Asks for sudo once up front so it",
         " is allowed to restart openvpn later."],
        "pentrail watch 20"),
    "browser": ("Log in to an in-scope web app by hand; pentrail keeps the tokens.",
        "pentrail browser [url] [--allow host] [--headless] [--for seconds] [--proxy host:port] [--why text]",
        ["Opens Firefox with a fresh profile (inside the project, removed afterwards), driven",
         " over WebDriver BiDi. Every request a page makes stops at pentrail first: in scope,",
         " your own machine or a host you --allow (a single sign-on page) goes on; anything",
         " else is blocked in strict mode and listed, like the scope guard does for commands.",
         "While you log in, pentrail keeps from in-scope hosts: JWTs and bearer tokens in",
         " requests, auth cookies (HttpOnly ones too), tokens a page stores in localStorage or",
         " sessionStorage, the paths the pages call (into the web docs), and a screenshot",
         " whenever a page settles (the same picture is kept once). Close the window or press",
         " Ctrl-C when you are done.",
         "Tokens become credentials (kind jwt, bearer or cookie; an assistant only sees them",
         " masked) and loot/tokens.env (mode 600: source it in your shell). A JWT is decoded",
         " (who, roles, algorithm, expiry; never verified), and what deserves a look becomes a",
         " lead: alg none, HS* with one shared secret, kid/jku/x5u in the header, no expiry.",
         "Use a token without showing it: {{jwt}}, {{bearer}} or {{cookie}} in a shot is the",
         " newest one for the command's host ({{jwt:<host>}} for another). The record, the",
         " logbook and the screenshot keep the placeholder; a runbook rerun takes the newest.",
         "--headless: no window, for a look and screenshots during recon. --for: close after",
         " that many seconds. --proxy: through Burp or ZAP (their certificates are accepted).",
         "PeTe: a window is browser_login (ask), --headless is web_content_discovery, and a",
         " {{jwt}} in a shot is credentialed_enum (ask). It never reads the tokens themselves."],
        "pentrail browser https://app.box.htb/login --allow login.microsoftonline.com   ;   "
        "pentrail shot -- curl -s -H 'Authorization: Bearer {{jwt}}' https://app.box.htb/api/users"),
    "shot": ("Keep a terminal screenshot as evidence, hands-off.",
        "pentrail shot [-q] [--by name] [-l label] [--why text] [--mark re] <command ...>   |   "
        "shot --last [lines]   |   shot --redraw <id> --mark re",
        ["<command>: checks it against the scope, runs it once, saves a terminal screenshot",
         " (PNG and SVG) and the text to the current phase's evidence/ folder",
         " (<box>_<date>_<label>), logs it, scrubs your redacted secrets, and reads the output",
         " like a capture does, with this command as 'Found by'. Flags go after the command",
         " name (or after --).",
         "The screenshot is drawn by pentrail: the tool's colours, the command at a prompt, a",
         " header (project, label, time, who ran it) and the --why as its caption. The PNG uses",
         " the console font Terminus (console-setup-linux); without it you get the SVG, or a",
         " PNG from termshot when 'pentrail config termshot_cmd' finds one.",
         "--mark / --ok / --dim <regex> (each may repeat, case ignored): lines that match turn",
         " red (what matters), green (what worked) or grey (noise). Past 60 lines the picture",
         " keeps the start, the marked lines and the end; the text file keeps everything.",
         "--redraw <id> --mark ...: draw a recorded command's screenshot again, now that you",
         " know which lines matter. The text evidence is not touched; the logbook says who",
         " redrew it with which marks.",
         "--last: while a capture is recording, screenshot the output since your previous",
         " --last (or the last N lines). This is how you snapshot a task you just ran",
         " interactively, without re-running it. It needs a capture, because a tool cannot",
         " read your terminal scrollback by itself.",
         "-q / --quiet: the same, but it prints only 'Saved:' and what was new (the output is",
         " in the evidence file) and exits with the tool's own exit code. Exit 3 always means",
         " the scope guard stopped it (BLOCKED goes to stderr); a tool's own 3 becomes 1.",
         "--by <name>, or PENTRAIL_ACTOR=<name> in the environment, records who ran it (an AI",
         " assistant, a script). It shows in the logbook, in 'Found by' and in the commands",
         " tables of the docs and the report. Without it, the command is yours. A command with",
         " a name like that never overrides the scope guard: scope-ok is refused (exit 3), and",
         " a tool the PeTe rules in 0-scope/scope.md deny is not run (exit 3).",
         "--why \"<reason>\": why it runs, kept with the command. 'trace', the logbook and",
         " 'runbook' show it, so whoever reads the record knows what the step was for."],
        "pentrail shot -l whoami id   ;   pentrail shot -q --why \"SMB signing\" --mark \"not required\" -- "
        "nmap -p445 --script smb2-security-mode 10.10.10.5   ;   pentrail shot --redraw 12 --mark 'db.sql'"),
    "ingest": ("Same parsing as capture, but on a file you already saved.",
        "pentrail ingest <file>",
        ["Reads any tool output (gobuster, ffuf, nmap, enum scripts, ...) and extracts",
         " the same leads, de-duplicated against what you already logged.",
         "Outcome: new attack vectors / creds / hostnames, or 'nothing new'."],
        "pentrail ingest scans/gobuster_80.txt"),
    "vectors": ("Review your attack vectors (the ways in you are tracking), by type.",
        "pentrail vectors [type]",
        ["Lists vectors sorted working > open > done > dead, each with its id, status and",
         " type. Pass a type to filter, e.g. 'pentrail vectors web' or 'vectors privesc'.",
         "Vectors are filled in automatically by capture/ingest and auto-tagged by type;",
         " add your own with 'vector add'."],
        "pentrail vectors sqli"),
    "vector": ("Add a way in by hand, change its status, or remove it.",
        'pentrail vectors [type] [--status s]  |  vector add "<desc>" [-t <type>]  |  vector <status> <id>  |  vector rm <id>',
        ["vectors lists them grouped by status - Open, Working, Dead, Done, each with its count",
         " (the studio's Leads board); a type keeps one type, --status one group.",
         "add: creates a vector (auto-numbered id) with an optional type. Types are free",
         " text; common ones: web sqli lfi rce upload cred smb kernel privesc lateral.",
         "status (open|working|dead|done) is the verb, like 'host own': vector working 3.",
         "rm: delete a wrong or mis-tagged vector by id.",
         "Outcome: the vector shows up in 'pentrail vectors' and the change is logged."],
        'pentrail vector add "SQLi in login.php?id=" -t sqli   ;   pentrail vector working 3'),
    "objective": ("The engagement's objectives: what you set out to achieve, and the outcome.",
        'pentrail objective add "<goal>" [-t <host>]  |  objective <active|blocked|met|open|dropped> <id> [evidence|reason]  |  objective rm <id>',
        ["Borrowed from an operation plan (OPPLAN): a round gets a purpose, not just steps.",
         "add: a goal (auto-numbered O1, O2 ...), on the active box or -t <host>.",
         "A status verb moves it: 'active' (being worked), 'blocked' (give the blocker as the",
         " rest of the line), 'met' (give the evidence - a finding F01 or a command #12),",
         " 'open' again, or 'dropped'. 'objective 3 met F02' and 'objective met O3 F02' both work.",
         "rm deletes one. Objectives head the report (aims and outcomes) and become Objective",
         " nodes in 'pentrail graph' (TARGETS the host). PeTe may propose and advance them;",
         " dropping and removing are yours."],
        'pentrail objective add "read the backups dump" -t 10.10.10.5   ;   pentrail objective met O1 F02'),
    "doctor": ("Check your environment so nothing fails later for a missing tool.",
        "pentrail doctor",
        ["Lists core tools (openvpn, ip, ping, script), the screenshot renderer, and the",
         " enumeration tools 'next' suggests, each marked ok or missing with an apt hint.",
         "Then it checks your config paths, how many .ovpn files are in vpn_dir, whether",
         " the wordlist exists, and whether web_tool is installed.",
         "Nothing is changed; it only reports. Run it once after installing pentrail."],
        "pentrail doctor"),
    "setup": ("Get from a fresh Kali to a ready pentrail in one guided command.",
        "pentrail setup [--yes] [--core-only] [--vpn-dir PATH] [--no-tools|--no-launcher|--no-shell|--no-ai] [--dry-run]",
        ["Walks five steps and explains each as it goes, asking before every change",
         " (sudo only for the install and apt steps):",
         " 1. install this script to /usr/local/bin/pentrail so 'pentrail' works anywhere;",
         " 2. install missing tools with apt - core (openvpn, iproute2, ping, script) and,",
         "    unless --core-only, the enumeration set (nmap, ffuf, smbclient, hydra, ...);",
         " 3. set vpn_dir, create base_dir/vpn_dir, and - if the configured wordlist is",
         "    missing - find the directory wordlists on this machine and let you pick one;",
         "    it also asks about auto_shot (off unless you say yes);",
         " 4. add the pcd() helper to your shell rc (idempotent);",
         " 5. copy the AI layer (PeTe) from the checkout's ai/ folder to",
         "    ~/.local/share/pentrail/ai, so 'pentrail ai install' finds it. No project changes;",
         "    pentrail works the same without it. --no-ai skips this step.",
         "It also explains how the VPN works (a persistent root daemon, no separate",
         " terminal needed). --yes runs it unattended; --dry-run shows the steps and",
         " changes nothing. termshot is not on apt, so it is only pointed to, not installed."],
        "pentrail setup   ;   pentrail setup --yes --vpn-dir ~/vpn"),
    "update": ("Pull the latest pentrail and make it the version that runs.",
        "pentrail update [--branch NAME] [--no-install] [--yes] [--dry-run]",
        ["Finds the source checkout (the repo you run it from, or the one setup recorded",
         " in config as src_repo), runs 'git pull --ff-only' on the current branch, and",
         " reinstalls pentrail.py to /usr/local/bin/pentrail so the new code is live.",
         "If setup copied the AI layer (PeTe) to ~/.local/share/pentrail/ai, it refreshes that",
         " copy too; projects keep their PeTe until 'pentrail ai update --all'.",
         "--branch pulls and switches to another branch first (e.g. main after a merge);",
         " --no-install pulls only; --yes answers every prompt; --dry-run changes nothing.",
         "A diverged branch stops it (nothing is reinstalled) so your local work is safe;",
         " network errors on the pull are retried with backoff."],
        "pentrail update   ;   pentrail update --branch main --yes"),
    "uninstall": ("Undo 'pentrail setup' - remove what it installed, keep your work.",
        "pentrail uninstall [--config] [--no-launcher] [--yes] [--dry-run]",
        ["Removes the /usr/local/bin/pentrail launcher (sudo) and its compiled cache in",
         " ~/.cache/pentrail, the pcd() helper from your shell rc and the AI layer's copy in",
         " ~/.local/share/pentrail/ai. If the VPN is still connected it offers to stop it",
         " first, since the root daemon would otherwise be left with no 'pentrail down' to",
         " stop it. --no-launcher keeps the launcher.",
         "Projects with PeTe in them keep it; 'pentrail ai remove <project>' takes it out.",
         "--config also deletes your config and VPN state (~/.config/pentrail and",
         " ~/.local/state/pentrail, including the redact list). Your pentest projects in",
         " base_dir are NEVER deleted - remove them yourself if you want them gone.",
         "--yes answers every prompt; --dry-run shows the steps and changes nothing."],
        "pentrail uninstall   ;   pentrail uninstall --config --yes"),
    "flag": ("Record a captured flag (HTB user.txt / root.txt and the like).",
        "pentrail flag <name> <value>     |     pentrail flag",
        ["Stores the flag against the active box. A name of user/root/system/admin also",
         " marks that box as owned. With no value it lists the flags you have.",
         "Outcome: a logbook 'flag' entry and, for user/root, an OWNED host."],
        "pentrail flag root 8f3b...e21"),
    "creds": ("Keep credentials structured so you can spray, brute-force and crack.",
        "pentrail creds   |   creds users|passwords|hashes   |   creds export [dir]",
        ["No args: list them, each shown as its kind (username/password/hash/ntlm).",
         "users/passwords/hashes: print just those values, one per line, to pipe to a",
         " file. export: write users.txt, passwords.txt and hashes.txt (default into",
         " loot/) and print ready netexec/hydra/hashcat commands for the active target.",
         "Creds come from capture/ingest (incl. secretsdump user:rid:lm:nt) or 'cred add'."],
        "pentrail creds export   ;   pentrail creds hashes > nt.txt"),
    "cred": ("Store one credential by hand.",
        "pentrail cred add <user>:<secret> [host]   (or just a <hash>)",
        ["Splits on the first ':'. A 32-hex secret is tagged ntlm, a long hex or $-string",
         " a hash, otherwise a password; a lone value with no ':' is stored as a secret.",
         "Outcome: it joins 'pentrail creds' and the export lists."],
        "pentrail cred add svc_sql:Summer2024   ;   pentrail cred add 31d6cfe0...089c0"),
    "next": ("Per open port, what ran against it; the scans still missing.",
        "pentrail next [host] [--steps] [--json]",
        ["Reads new files in 1-enum/scans/ and shows, for the active box (or the host you",
         " name), every recorded command per open port: id, time, command, and who ran it",
         " when it was not you (with their reason). A command counts for a port by its -p",
         " list, the port in a URL or host:port, or the service it enumerates. Port scans of",
         " the default or all ports are under Scans, with the coverage still missing: all TCP",
         " ports, versions (-sV) of every open port, UDP, and virtual hosts on a web port.",
         " A scan of a range that holds the host counts; one that --excludes it does not.",
         "--steps (or 'pentrail suggest'): the standard enumeration steps per port as commands",
         " with the host filled in, the done ones dimmed with the ids of the commands that did",
         " them. The web brute-force step uses 'pentrail config web_tool' and 'wordlist'.",
         "--json: the plan for scripts and AI assistants. Every step has its source (playbook",
         " or coverage), done or not, and the ids of the commands that did it. No credentials.",
         "Outcome: what you did per port, in one screen; the output: pentrail show <id>."],
        "pentrail next   ;   pentrail next 10.10.10.6 --json"),
    "ai": ("PeTe, pentrail's optional AI layer for Claude Code ('pentrail pete' is the same).",
        "pentrail pete [install|status|update|remove] [project]  |  pete status|update --all  |  pete brief",
        ["pentrail works the same without it. 'pentrail pete' alone shows the status of the active",
         " project and what to do next. 'pentrail setup' copies the layer (ai/ in the repo)",
         " to ~/.local/share/pentrail/ai; then, per project (default: the active one):",
         "ai install: CLAUDE.md, .claude/skills/ (14 skills) and .claude/settings.json (permissions,",
         " the hooks, PENTRAIL_ACTOR=pete and PENTRAIL_PROJECT=<the project>), the PeTe rules under",
         " Rules of engagement in 0-scope/scope.md (once), and .claude/pentrail-ai.json with the",
         " version. A CLAUDE.md of yours is kept as CLAUDE.md.bak; a settings.json of yours is",
         " merged, never overwritten. Running it again changes nothing. 'new --ai' does the same.",
         "ai status: installed or not, the version you have, missing files, hooks and rules, and",
         " whether the 'pentrail' on PATH can run the hooks. Exit 1 when something is missing.",
         "ai update: the PeTe you have into the project (--all: every project with PeTe). Files",
         " of PeTe's you changed are kept as .bak. ai remove: takes out what ai install put in",
         " (not files you changed); the PeTe rules stay in scope.md. The folder stays mode 700.",
         "Then: cd into the project, run claude, and trust the folder. Claude Code calls two hooks:",
         "sessionstart: the session brief (project, scope, PeTe rules, hosts and plan, what runs,",
         " leads, findings, the last logbook lines; never credentials) becomes PeTe's context,",
         " and you get a one-line greeting.",
         "pretooluse: before every Bash command and web fetch PeTe makes. It stops commands aimed",
         " at hosts outside the scope, and commands aimed at in-scope hosts that do not go through",
         " 'pentrail shot' (with the shot command to use instead); scope overrides; edits of the",
         " scope, logbook and PeTe's own files; and tools the PeTe rules deny (asks you for 'ask').",
         " Everything else gets no decision from it: Claude Code's permission rules decide.",
         " Stops are logged ('hook blocked', by pete).",
         " PeTe never runs the pentrail commands that change its guardrails (scope add/out, the",
         " guard, pete_rules, capture, ai install/update/remove, setup, update, uninstall).",
         "ai statusline: the line Claude Code shows under the prompt: the project, the active",
         " box, the phase, open leads, what runs now and the scope guard.",
         "ai brief prints the brief, so you can see what PeTe sees.",
         "What PeTe did: 'pentrail trace --by pete' (each command with its why), 'pentrail notes'",
         " (its round plans and dead ends), 'pentrail runbook --by pete' (all of it, to run again)."],
        "pentrail new box1 10.10.10.5 --ai   ;   pentrail pete install box1   ;   pentrail pete"),
    "seen": ("Check whether something already ran against a host, before you run it.",
        "pentrail seen <host> <tool|nse-script|text>",
        ["Looks through every recorded command against the host: yours (captures, shots,",
         " ingested files) and an AI assistant's. A tool name matches the tool, and ffuf,",
         " feroxbuster, gobuster, dirsearch, dirb and wfuzz count as one; else an nmap script",
         " name (ssl-cert, smb-vuln-*; -sC counts as 'default'); else any text in the command",
         " line (-p-, raft-medium). full-tcp, versions, udp and vhosts ask the coverage checks.",
         "A command running right now counts too: a shot in flight, or the command in your",
         " capture. Exit 0 and the matching commands if it ran (or runs), 1 if not."],
        "pentrail seen 10.10.10.5 gobuster   ;   pentrail seen 10.10.10.5 -p-"),
    "trace": ("See what ran against each host, when, by whom and where its output is.",
        "pentrail trace [-H host] [-t tool] [--by who] [--sort old|new] [--json]",
        ["Per host, oldest first: command id, time, phase, who ran it (you, or the name of an",
         " AI assistant or script), where it came from (capture = a recording in evidence/*.log,",
         " shot = evidence/*.txt, ingest = a tool file in scans/), exit code, the command and",
         " its output file. A range scan is listed under every host in it, and so is a command",
         " whose results landed on that host. 'Running now' lists what has not finished yet.",
         "-t keeps one tool (or nmap script, or text). --by keeps one actor's commands (pete,",
         " a script's name, or 'you'). --sort new shows the newest command first within each",
         " host (default old = oldest first). A command run with --why shows its reason under it.",
         " --json is for scripts: passwords in command lines are masked.",
         "To run what you see again: 'pentrail runbook' with the same filters."],
        "pentrail trace -H 10.10.10.5   ;   pentrail trace --by pete --sort new   ;   pentrail trace -t nmap --json"),
    "runs": ("See what ran together - your rounds, PeTe's rounds and your captures - newest first.",
        "pentrail runs [-v]",
        ["One line per run: when it started, what it was (round n of yours, PeTe round n,",
         " capture), the host, the command ids and how it went (3 ran, 4 by hand, stopped;",
         " or 2 commands, 1 failed). A round of yours comes from 'pentrail round'; PeTe's",
         " rounds are its shots whose --why starts 'round <n>: '; a capture is what one",
         " recording holds. -v lists each step with its outcome, or each command with its",
         " exit code. Command lines are masked, as in trace.",
         "To run one again: 'pentrail runbook --ids' with its ids."],
        "pentrail runs   ;   pentrail runs -v"),
    "runbook": ("Turn what ran into a script that runs it again, for a retest or to repeat PeTe's work.",
        "pentrail runbook [-H host] [-t tool] [--by who] [--phase p] [--ids 3,7] [-o file]",
        ["The recorded commands that match (the same filters as trace), oldest first, as a",
         " shell script. Each step is 'pentrail shot -q --why \"rerun of #<id>: ...\" -- <command>',",
         " so the scope guard checks it again and the rerun gets its own id and evidence, next",
         " to the original. Above each step: the original id, time, phase, who, source, exit",
         " code, the PeTe rule it falls under and its why.",
         "Credentials stay masked: steps that need one are commented out, and so are",
         " interactive sessions (ssh, evil-winrm, nc, ...). Pipes and redirects run under sh -c.",
         "-o writes the script to a file (mode 700) and logs it; without -o it is printed.",
         " Read it, then: sh <file>."],
        "pentrail runbook --by pete --ids 14,15,16 -o rerun.sh   ;   pentrail runbook -H 10.10.10.5"),
    "graph": ("Export the record as a graph, for Neo4j, a BloodHound-style viewer or Gephi.",
        "pentrail graph [--format json|graphml|cypher] [-o file]",
        ["Everything you recorded already forms a graph; this writes it out. Nodes: the",
         " project, each host, its services and web paths, the leads, the findings, the",
         " credentials and the commands that ran. Edges follow the usual convention so a",
         " graph-trained eye reads it: CONTAINS, EXPOSES (host->service), HOSTS (host->url),",
         " RUNS (command->host), HAS_VULN (->finding/lead), LEADS_TO (lead->finding),",
         " DERIVED_FROM (lead->command), AUTHENTICATES_TO (cred->host) and PIVOTS_TO",
         " (host->host, from 'pentrail pivot').",
         "--format json (default, a {nodes, edges} document), graphml (for Gephi/yEd) or",
         " cypher (MERGE statements to load into Neo4j). -o writes to a file; without it the",
         " graph is printed. Read-only - it changes nothing - and credentials are masked, the",
         " same as 'trace' and '--json', so the export holds no secret.",
         "The GUI's 'Explore' web is this same graph; the export is its terminal twin."],
        "pentrail graph --format cypher -o box.cypher   ;   pentrail graph | jq '.nodes[].kind'"),
    "techniques": ("MITRE ATT&CK coverage: the techniques you tagged on shots, by tactic.",
        "pentrail techniques [--json]",
        ["Tag a step with its ATT&CK technique when you run it:",
         "  pentrail shot -T T1046 --why 'service discovery on 445' -- nmap -p445 10.10.10.5",
         "-T (or --technique) is repeatable and takes an id like T1046 or a sub-technique",
         " T1021.002; '1046' and 't1046' are accepted and normalised. 'techniques' then lists",
         " what the engagement exercised, grouped by tactic, with the commands behind each (so",
         " you can read them with 'pentrail show'). The report gets an ATT&CK techniques table,",
         " and 'pentrail graph' adds a Technique node per id with a USES_TECHNIQUE edge from the",
         " command. A common set of ids carry a name and a tactic; an unknown id is still",
         " recorded and shown by its id. PeTe may tag its own steps - good for the trail."],
        "pentrail shot -T T1135 -- smbclient -L //10.10.10.5/ -N   ;   pentrail techniques"),
    "panic": ("Kill switch: stop everything and lock the project down until you clear it.",
        "pentrail panic [-m <why>] | pentrail panic --clear",
        ["When something goes wrong - a command hitting the wrong host, a tool running away,",
         " a client calling to stop - 'panic' stops it all at once. It signals the pentrail",
         " commands still in flight (your shots, PeTe's), brings the VPN down to cut the route",
         " to the lab, and sets a halt flag. While halted, the scope gate refuses every target",
         " command (shot and capture) and the guardrail denies every command and fetch PeTe",
         " makes - both fail closed - so nothing new touches a target. Read-only commands",
         " (status, trace, graph, show) still work, so you can look at what happened.",
         "It is yours, not PeTe's: PeTe can neither set nor clear it. A foreground tool you",
         " started in your own shell is not pentrail's to kill - check it has really stopped.",
         "'panic --clear' lifts the halt and lets work run again; -m records why you hit it."],
        "pentrail panic -m 'client asked us to stop'   ;   pentrail panic --clear"),
    "gate": ("Open or close a PeTe rule - the tester's deliberate opt-in for gated work.",
        "pentrail gate <rule> <off|ask|allow>",
        ["By default PeTe does recon, enumeration, triage and reporting and stops at the finding.",
         " 'gate' lets you, the tester, open a rule so PeTe may go further - on this project only,",
         " written into 0-scope/scope.md where you can see and edit it. off = deny, ask = PeTe's",
         " own yes every time, allow = after one 'go' per round.",
         "Gateable rules: exploitation (run a known exploit, confirm a web finding), credentialed_enum",
         " (use creds already found or handed to PeTe), vuln_scripts, browser_login, root_commands.",
         "Even with a gate open PeTe stays on the rails: in scope, through 'pentrail shot', asking",
         " per command, every step recorded - and it can never open a gate itself (gate is the",
         " tester's, like scope and panic).",
         "Refused: brute_force, password_spraying, dos, mitm and cracking stay deny whatever you pass;",
         " a tester who truly wants one edits scope.md by hand."],
        "pentrail gate exploitation ask   ;   pentrail gate credentialed_enum allow   ;   pentrail gate exploitation off"),
    "show": ("Read the output of one command again, without running it again.",
        "pentrail show <id> [-n lines]",
        ["Prints what a recorded command printed, colours and progress bars stripped, from",
         " its command line on: for a capture the lines it spans in the recording, for a shot",
         " its text evidence, for an ingested file the file itself. Ids are in 'pentrail",
         " trace' and 'pentrail seen'. -n limits it (default 200 lines, 0 = all)."],
        "pentrail show 12   ;   pentrail show 12 -n 0 | less"),
    "repo": ("Scan a local repo or folder you own and write a code-review report with improvements.",
        "pentrail repo scan <path> [--name NAME]   |   pentrail repo list   |   pentrail repo report [name]",
        ["Static and read-only: it reads your files, it never runs them. It counts files and",
         " lines per language, finds dependency manifests (requirements.txt, package.json,",
         " go.mod, Cargo.toml, Dockerfile, ...), TODO/FIXME/HACK markers, the largest files,",
         " and lines that look like a key, token or password. A spotted secret is shown by",
         " type and location with its value masked - the value is never stored, and the whole",
         " report goes through your redact list - so nothing an AI assistant reads holds a",
         " credential.",
         "The report lands in repo/<name>.md with an Improvements section (missing tests,",
         " README or LICENSE, oversized files, secrets to rotate, markers to triage), ordered",
         " High/Medium/Low. PeTe can read it and turn the real ones into patches.",
         "It refuses to scan the project's own loot/ or .browser/ (its secret store).",
         "repo list shows what was scanned; repo report [name] prints the report's path."],
        "pentrail repo scan ~/code/myapp   ;   pentrail repo scan . --name webapp   ;   pentrail repo list"),
    "round": ("Run a round of enumeration yourself, no AI: the steps of 'next' not done yet.",
        "pentrail round [host] [--skip 3,5] [--go]",
        ["Takes the per-port steps 'pentrail next --steps' would show for the host (the active",
         " box by default), drops the ones already run, checks each against the PeTe rules, and",
         " runs them one by one through 'pentrail shot' - so each is scope-checked, recorded and",
         " repeatable. It prints the round and asks before running; --go skips the prompt.",
         " --skip leaves step numbers out. A step the rules mark ask is shown but not run on its",
         " own; a deny step is never run. An actor (PENTRAIL_ACTOR) cannot drive a round: PeTe",
         " runs its rounds itself, one shot per step."],
        "pentrail round 10.10.10.5   ;   pentrail round --skip 2,4 --go"),
    "step": ("Add your own enumeration steps to a project; they feed next, PeTe's plan and 'round'.",
        "pentrail step   |   pentrail step add <port|service|web> \"<command>\"   |   pentrail step rm S<id>",
        ["No args lists your steps. 'add' takes a port (445), a service name (smb, http, winrm)",
         " or 'web', then a command with the host in it: {t} is the IP, {name} its hostname (else",
         " the IP), {url} is scheme://IP:port and {p} the port. The step then shows up for every",
         " host with that port/service open, in 'pentrail next --steps', in PeTe's plan and in",
         " 'pentrail round'. Use {{jwt}}/{{cookie}} for a token, never a real secret (secrets are",
         " masked). 'rm S<id>' removes one; what it already ran stays in the record. The steps are",
         " the tester's: an actor cannot add or remove them."],
        "pentrail step add smb \"enum4linux-ng -A {t}\"   ;   pentrail step add web \"curl -sI {url}\" --why headers"),
    "config": ("Show or change settings.",
        "pentrail config [key] [value]",
        ["No args prints all; a key prints its value; key + value sets it. Keys include",
         " base_dir, vpn_dir, default_vpn, web_tool, wordlist, termshot_cmd,",
         " connect_timeout, stale_minutes, vpn_iface, scope_guard, scope_allow, author.",
         "auto_shot on: in a capture, every command that finds something (a port, web path, name,",
         " lead, credential) is kept as a screenshot of its command line and output, next to",
         " the recording, and linked from the command ('pentrail trace' marks it).",
         "pete_rules on: new projects get the PeTe rules in 0-scope/scope.md, under Rules of",
         " engagement: what an AI assistant may run on its own (allow), only after your yes",
         " (ask), or never (deny). Edit them per project. The report leaves them out.",
         "ai_auto on: 'pentrail new' also puts PeTe in the project, as with --ai.",
         "auto_shot, pete_rules and ai_auto are off until you turn them on (on/off, or true/false)."],
        "pentrail config auto_shot on   ;   pentrail config ai_auto on"),
    "set": ("Keep project facts you reach for often.",
        "pentrail set <key> <value>   |   pentrail set",
        ["Stores a key/value on the project: domain, dc-ip, base-dn, url, anything. No",
         " args lists them; a key alone prints its value. The domain is also detected",
         " automatically from nmap/ldap/smb output during capture/ingest.",
         "Facts show up in 'pentrail status' and on the home screen."],
        "pentrail set domain blackfield.local"),
    "focus": ("Note what you are working on right now.",
        "pentrail focus <text>   |   pentrail focus",
        ["Records a one-line current focus, shown on the home screen and in status, so",
         " after a break you see what you were in the middle of. No text shows it.",
         "Outcome: a 'focus' logbook entry and the line on your home screen."],
        'pentrail focus "LDAP enum for usernames"'),
    "redact": ("Stop your OWN credentials ever being captured.",
        "pentrail redact add <value...>   |   pentrail redact list   |   pentrail redact clear",
        ["Register the secrets you log in to tools with (your vault password, API tokens,",
         " your own usernames). pentrail stores only their SHA-256, so the values are",
         " never written anywhere, and scrubs them to [REDACTED] in every capture/ingest",
         " and in the saved evidence file, so they are never parsed or logged as creds.",
         "Note: passwords typed at a real prompt (ssh/sudo) are not captured anyway; this",
         " covers command-line creds and pasted tokens. It matches delimiter-separated",
         " occurrences, so prefer '-p Secret' over the glued '-pSecret'. It is global",
         " (applies to every project) and needs no active engagement."],
        "pentrail redact add 'MyVaultPass!' hunter2 my.ops.username"),
    "pivot": ("Record lateral movement from one host to another.",
        "pentrail pivot <from> <to> [--via note]",
        ["Logs that you moved from one host to another; adds the destination as a tracked",
         " host if it is new. --via records how (reused creds, pass-the-hash, SSH key).",
         "Outcome: a 'pivot' logbook line and the movement chain in 'pentrail map'."],
        'pentrail pivot 10.10.10.5 10.10.10.7 --via "reused SSH key"'),
    "hostfile": ("Put names for a box in /etc/hosts, see them, take them out again.",
        "pentrail hostfile [list] | add [ip] <name...> | rm <name|ip...> | clean [--all]",
        ["add: one line per name, '<ip>  <name>  # pentrail:<project>'. No ip: the active box.",
         " 'pentrail hostfile 10.10.10.5 dc01.htb' is the same as add. A name pentrail added",
         " before moves to the new ip (a box reset). A line of yours with that name is changed",
         " only after you say yes (-y: without asking). After adding, it says whether the name",
         " is now in scope (a name pointing at an in-scope IP is).",
         "list (or no action): pentrail's lines, with their project. rm: pentrail's lines for",
         " those names or IPs. clean: this project's lines; --all: every project's.",
         "Your own lines are never removed. Writing /etc/hosts needs sudo; reading does not.",
         "'pentrail resolve' is the older name of add (and resolve --clean of clean --all)."],
        "pentrail hostfile add 10.10.10.5 dc01.box.htb box.htb   ;   pentrail hostfile rm dc01.box.htb"),
    "resolve": ("Add target hostnames to /etc/hosts (needs sudo for that one write). See also: hostfile.",
        "pentrail resolve [ip] <name...>   |   pentrail resolve --clean",
        ["ip defaults to the current target. On a box reset with a new IP, re-running",
         " replaces pentrail's own old line; it never touches entries you added yourself.",
         "--clean removes every line pentrail added."],
        "pentrail resolve dc01.htb blackfield.htb"),
}

def print_command_detail(name):
    e = DETAILS.get(name)
    if not e:
        return False
    what, usage, body, example = e
    print(f"{B}pentrail {name}{N} - {what}\n")
    print(f"{B}Usage{N}  {usage}\n")
    for line in body:
        print(f"  {line}")
    print(f"\n{B}Example{N}")
    print(f"  {DIM}${N} {example}")
    return True


def print_home(_args=None):
    print_banner()
    print(f"\n  {DIM}For authorized labs, engagements and bug bounty programs only.{N}\n")
    d = current_dir()
    if d:
        project_summary(d, loglines=3)
        print(f"\n{BOLD}Carry on{N}")
        _cmd("pentrail capture <phase>", "record a shell; scope-checked, auto-documented")
        _cmd("pentrail next", "per port: what you ran, what is untouched")
        _cmd("pentrail hosts", "hosts, ports and what you found")
        _cmd("pentrail finding <vector-id>", "a confirmed lead becomes a finding")
        _cmd("pentrail report --html", "the report, filled from your docs")
    else:
        box("no active project", [f"start one     {G}pentrail new <name> <target>{N}",
                                  f"come back to  {G}pentrail resume{N}"])
        print(f"\n{BOLD}Get started{N}")
        _cmd("pentrail setup", "install pentrail + missing tools, set vpn_dir")
        _cmd("pentrail new <name> <target>", "new project: phases, docs, scope, VPN")
        _cmd("pentrail resume", "resume the project you last worked on")
        _cmd("pentrail list", "list existing projects")
        projs = [x.name for x in _projects()]
        if projs:
            print(f"\n  {DIM}Projects: {', '.join(projs[:12])}{N}")
        print(f"\n{BOLD}A box from start to report{N}")
        for i, step in enumerate(FLOW, 1):
            print(f"  {C}{i}{N} {step}")
    print(f"\n{DIM}All commands:{N} {G}pentrail help{N}   {DIM}one command:{N} {G}pentrail help <command>{N}")

def print_help_guide(_args=None):
    print(f"{B}pentrail{N} - the pentest logbook (for authorized labs, engagements and bug bounties)\n")
    print("Usage: pentrail <command> [args]")
    print(f"       {DIM}pentrail help <command>   full explanation + example for one command{N}\n")
    for title, rows in HELP_SECTIONS:
        print(f"{C}{_u('▌', '#')}{N} {BOLD}{title}{N}")
        for row in rows:
            cmd, first, *more = row
            if len(cmd) < 30:
                print(f"  {G}{cmd:<30}{N}{first}")
            else:
                print(f"  {G}{cmd}{N}")
                print(f"  {'':<30}{first}")
            for extra in more:
                print(f"  {'':<30}{extra}")
        print()
    print(f"{B}Typical flow{N}")
    for line in FLOW:
        print(f"  {DIM}${N} {line}")
    print(f"\nConfig lives in {CONFIG_FILE}")
    print(f"{DIM}Environment: PENTRAIL_PROJECT=<project> pins a shell (or an AI session) to a project;"
          f"\n             PENTRAIL_ACTOR=<name> records who ran the commands (an AI assistant, a script).{N}")

DETAILS.update({
    "note": ("Jot something down about a target while you work.",
        "pentrail note [-t <host>|none] <text>",
        ["Adds note N<n> to the active box (-t another host, -t none for the project), in",
         " the phase you are in. Inside a capture it also remembers the command you ran last.",
         "It appears in notes.md (grouped by host, with 'mentioned in' backlinks) and in the",
         " host's 'Logged notes' in 1-enum/enum.md. Hosts (IP, name, alias), leads (#3),",
         " findings (F01) and other notes (N2) you mention become links. It is also a line",
         " in the logbook. Change or remove one with 'pentrail notes edit|rm <N>'."],
        'pentrail note "login on :8080 looks default, try on 10.10.10.6 - see #3"'),
    "notes": ("Read back your notes, for everything or for one host.",
        "pentrail notes [host]   |   notes edit <N> \"<text>\"   |   notes rm <N>",
        ["No args: every note. A host: its own notes plus the notes that mention it.",
         "edit replaces a note's text; rm removes it (its number is never reused, so links",
         " in other notes do not end up pointing at a different note)."],
        "pentrail notes 10.10.10.6   ;   pentrail notes edit 4 \"creds work on SMB too\""),
    "new": ("Start a project: one folder per phase, working docs, scope and the VPN.",
        "pentrail new <name> [target ...] [--vpn | --no-vpn] [--ai | --no-ai]",
        ["Creates ~/pentests/<name>/ with 0-scope ... 5-report folders, a Markdown doc per",
         " phase, a logbook, and makes it the active project. Targets (IPs, ranges, domains,",
         " *.domain or URLs) go into 0-scope/scope.md as in scope; the first host becomes",
         " the active box.",
         "With an IP or a range among the targets (a lab box) it asks whether to start the VPN",
         " (Enter: yes; --vpn: without asking; --no-vpn: never) and which hostnames to put in",
         " /etc/hosts for the box (Enter: none). Domains only (bug bounty, a web app): no VPN",
         " and no question. Run without a terminal it starts nothing unless you pass --vpn.",
         "--ai also puts PeTe, the AI layer for Claude Code, in it (see 'pentrail help ai');",
         " 'pentrail config ai_auto on' makes that the default, --no-ai skips it once.",
         "Outcome: a ready workspace; 'source .env' gives you $TARGET and $VPN_IP."],
        "pentrail new blackfield 10.10.10.192   ;   pentrail new acme '*.acme.com' --ai"),
    "capture": ("Record the shell you work in; document everything it finds.",
        "pentrail capture [phase|label] [--warn | --guard strict|warn|off] [--plain]",
        ["Starts a recording shell (bash or zsh) in the phase you name (recon/enum, foothold,",
         " privesc, lateral, ...); the recording and shots go to that phase's evidence/.",
         "Each command is recorded with its time, folder and exit code, with variables like",
         " $TARGET filled in. Before a command runs, every host in it is checked against",
         " 0-scope/scope.md: outside scope it is stopped (scope-ok <command> runs it once,",
         " logged). After each command its output is read: ports with versions, web paths,",
         " hostnames, leads; each is kept with the command that found it and written to the",
         " docs right away, so you can look things up instead of running them again.",
         " A command whose line names no host is read by the capture itself within seconds.",
         "Only in-scope results are logged. pentrail's own output is never re-read, and output",
         " from a target cannot add or hide a command: the capture signs its own markers.",
         "--warn (or --guard strict|warn|off) sets the guard for this capture only: warn",
         " reports out-of-scope commands and logs them, but lets them run. Typing",
         " 'pentrail scope guard strict|warn|off' inside the capture switches it right away.",
         "--plain records without the hook (no guard, the recording is split at prompts).",
         "With 'pentrail config auto_shot on', every command that finds something is kept as a",
         " screenshot (text, and a PNG when termshot is installed) of its command line and output."],
        "pentrail capture recon   ;   pentrail capture privesc --warn"),
    "scope": ("Say what you may test; the capture shell enforces it.",
        "pentrail scope [add|out|check [--json]|resolve|guard] ...",
        ["The scope is 0-scope/scope.md: edit it or paste a program's scope under '## In",
         " scope' and '## Out of scope', one asset per line. Assets: 10.10.10.5,",
         " 10.10.10.0/24, 10.10.10.1-50, app.example.com, *.example.com, or a URL.",
         "add / out append to those sections; check tells you whether a host, URL or whole",
         " command line is in scope (no quotes needed) and answers with its exit code too:",
         " 0 all in scope (or your own machine or a tooling host), 3 something is out of",
         " scope, not in scope or a conflict, 2 no host found, 4 no scope set. --json prints",
         " the verdicts for scripts. guard sets strict (stop), warn (report and log, let it",
         " run) or off. Run outside a capture, guard changes the setting; run inside one, it",
         " changes only that capture, at once. 'capture --warn' starts a capture in warn mode.",
         "Names and DNS: a hostname whose addresses all fall inside your in-scope IPs or",
         " ranges counts as in scope; captures look new names up in DNS and 'scope resolve'",
         " looks up all of them. They are listed under 'Resolved into the scope' in scope.md.",
         "Conflicts are listed there too, and the guard stops them: an out-of-scope name that",
         " resolves into an in-scope range (that IP becomes a conflict; settle it by listing",
         " the IP under In or Out of scope, or leave it out with --exclude), an in-scope name",
         " that resolves to an out-of-scope address, a name only partly inside the scope,",
         " and entries that are both in and out. Out of scope always wins."],
        "pentrail scope add '*.example.com'   ;   pentrail scope check curl https://blog.example.com"),
    "phase": ("Show or set the methodology phase you are in.",
        "pentrail phase [scope|enum|foothold|privesc|lateral|report]",
        ["The phase decides where captures and shots go (its folder's evidence/) and which",
         " doc lists the commands. 'pentrail capture <phase>' sets it too."],
        "pentrail phase foothold"),
    "finding": ("Write up a vulnerability: one file per finding, reused by the report.",
        "pentrail finding [<vector-id> | \"<title>\" | F01] [-s severity] [--sort severity|asset|id|status] [--status s]",
        ["No args lists findings. --sort orders them by severity (default), asset, id or",
         " status; --status keeps only one status (e.g. open, confirmed). A vector id creates",
         " 5-report/findings/F01-....md prefilled with severity, weakness, asset, the command",
         " that found it, the output and the evidence file; a title creates an empty one. F01",
         " prints it clean, ready to paste into a bug bounty platform. Fill in Summary, Impact",
         " and Remediation."],
        "pentrail finding --sort asset   ;   pentrail finding --status open   ;   pentrail finding \"Exposed .git\" -s low"),
    "report": ("Fill the report template from everything you recorded, and export it.",
        "pentrail report [--mask] [--html] [--pdf]",
        ["5-report/report.md has your sections (executive summary, conclusion) and auto blocks",
         " pentrail fills: project details, scope and rules, findings overview by severity,",
         " the findings themselves, a walkthrough from your phase docs, and an appendix with",
         " hosts and ports, names, credentials, commands, evidence and the timeline.",
         "Figures, drawn from the record into 5-report/figures/ (SVG): the attack path (per",
         " host what was found at each stage, the flags, 'host own' and 'pivot --via' between",
         " hosts; a finding's stage is the phase it was found in), a map of every web site's",
         " paths with status codes and the findings and leads on them, and the findings by",
         " severity. report.md links them; report.html carries them inline.",
         "--mask hides secrets; --html writes a styled report.html (print it to PDF);",
         " --pdf also converts it with chromium, wkhtmltopdf or pandoc when installed."],
        "pentrail report --html   ;   pentrail report --mask --pdf"),
    "docs": ("Find the working docs and refresh their auto blocks.",
        "pentrail docs",
        ["Lists each phase doc and creates any that are missing (older projects get them",
         " too). Auto blocks sit between 'pentrail:auto' and 'pentrail:end' markers; write",
         " anywhere else in the files and pentrail leaves it alone."],
        "pentrail docs"),
    "hosts": ("See what you know about the hosts, without running anything again.",
        "pentrail hosts [ip|name] [--json]",
        ["No args: every host with OS, owned flag and open ports, plus the movement chain.",
         "With a host: its ports with versions and the command that found each, web paths,",
         " hostnames and leads.",
         "--json: hosts, ports, names, web paths, leads and notes for scripts and AI",
         " assistants; never credentials (passwords in leads and notes are masked)."],
        "pentrail hosts 10.10.10.5   ;   pentrail hosts --json"),
    "names": ("Hostnames, vhosts and subdomains seen in scope.",
        "pentrail names [--plain]",
        ["Each with its IP when known and the command that found it. --plain prints one per",
         " line, to feed other tools."],
        "pentrail names --plain > 1-enum/names.txt"),
})

# ----------------------------------------------------------------------------- CLI
def build_parser():
    import argparse         # here, not at the top: the hooks never parse a command line
    p = argparse.ArgumentParser(prog="pentrail", description="the pentest logbook (authorized work only)")
    p.add_argument("--version", "-V", action="version", version=f"pentrail {VERSION}")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("version", help="print the version").set_defaults(
        func=lambda a: print(f"pentrail {VERSION}"))

    s = sub.add_parser("new", help="start a project: phase folders, docs, scope, VPN")
    s.add_argument("name"); s.add_argument("targets", nargs="*")
    s.add_argument("--vpn", action="store_true", help="start the VPN without asking (IP targets ask, domains never)")
    s.add_argument("--no-vpn", action="store_true", help="do not start the VPN")
    s.add_argument("--ai", action="store_true", help="also put PeTe, the AI layer for Claude Code, in it")
    s.add_argument("--no-ai", action="store_true", help="no PeTe, even with 'config ai_auto on'")
    s.set_defaults(func=cmd_new)
    s = sub.add_parser("use", help="switch to an existing project (no VPN)")
    s.add_argument("name"); s.set_defaults(func=cmd_use)
    s = sub.add_parser("resume", help="come back: switch, reconnect VPN, show where you left off")
    s.add_argument("name", nargs="?"); s.set_defaults(func=cmd_resume)
    sub.add_parser("list", aliases=["ls"], help="list projects").set_defaults(func=cmd_list)
    s = sub.add_parser("target", help="set the active box: target <ip|name>")
    s.add_argument("ip"); s.add_argument("name", nargs="?"); s.set_defaults(func=cmd_target)
    s = sub.add_parser("phase", help="show or set the methodology phase")
    s.add_argument("name", nargs="?"); s.set_defaults(func=cmd_phase)
    sub.add_parser("docs", help="list the working docs and refresh them").set_defaults(func=cmd_docs)
    s = sub.add_parser("scope", help="scope: show | add | out | check | guard")
    s.add_argument("--json", action="store_true", help="scope check: the verdicts as JSON")
    # REMAINDER: 'scope check nmap -sV 10.10.10.5' needs no quotes, and '--json' may come
    # before or after what is checked (cmd_scope picks it out)
    s.add_argument("action", nargs="?"); s.add_argument("rest", nargs=argparse.REMAINDER)
    s.set_defaults(func=cmd_scope)

    s = sub.add_parser("up", aliases=["connect"], help="connect the VPN")
    s.add_argument("file", nargs="?"); s.set_defaults(func=lambda a: vpn_up(a.file))
    sub.add_parser("down", aliases=["stop"], help="disconnect").set_defaults(func=lambda a: vpn_down())
    s = sub.add_parser("restart", help="reconnect the VPN")
    s.add_argument("file", nargs="?"); s.set_defaults(func=lambda a: vpn_restart(a.file))
    sub.add_parser("status", aliases=["st"], help="VPN + project status").set_defaults(func=lambda a: vpn_status())
    s = sub.add_parser("check", aliases=["diag"], help="diagnose the connection")
    s.add_argument("ip", nargs="?"); s.set_defaults(func=cmd_check)
    s = sub.add_parser("watch", help="monitor VPN, auto-restart when it hangs")
    s.add_argument("interval", nargs="?", type=int, default=30); s.set_defaults(func=cmd_watch)

    s = sub.add_parser("log", help="show the logbook")
    s.add_argument("n", nargs="?", type=int); s.set_defaults(func=cmd_log)
    s = sub.add_parser("note", help="a quick note on the active box (-t <host> for another)")
    s.add_argument("-t", "--target", help="the host it is about (default: the active box; 'none' = project)")
    s.add_argument("text", nargs="+"); s.set_defaults(func=cmd_note)
    s = sub.add_parser("notes", help="list notes [host] | rm <N> | edit <N> \"<text>\"")
    s.add_argument("rest", nargs="*"); s.set_defaults(func=cmd_notes)
    s = sub.add_parser("capture", help="record the shell: scope guard, per-command docs")
    s.add_argument("label", nargs="?")
    s.add_argument("--plain", action="store_true", help="record without the shell hook")
    s.add_argument("--guard", choices=GUARD_MODES, help="scope guard for this capture only")
    s.add_argument("--warn", dest="guard", action="store_const", const="warn",
                   help="this capture only reports out-of-scope commands (same as --guard warn)")
    s.set_defaults(func=cmd_capture)
    s = sub.add_parser("shot", help="screenshot a command (shot <cmd>) or recent capture output (shot --last)")
    s.add_argument("-l", "--label")
    s.add_argument("-q", "--quiet", action="store_true",
                   help="print only where it was saved and what was new; exit with the tool's exit code")
    s.add_argument("--by", help="who runs it, kept with the command (default: $PENTRAIL_ACTOR, else you)")
    s.add_argument("--why", help="why it runs, kept with the command: trace, the logbook and runbook show it")
    s.add_argument("-T", "--technique", action="append", metavar="ID",
                   help="tag with a MITRE ATT&CK technique id (T1046, T1021.002); repeatable")
    s.add_argument("--mark", action="append", metavar="REGEX", help="highlight matching lines in red: what matters")
    s.add_argument("--ok", action="append", metavar="REGEX", help="highlight matching lines in green: what worked")
    s.add_argument("--dim", action="append", metavar="REGEX", help="grey out matching lines: noise")
    s.add_argument("--redraw", metavar="ID", help="draw command ID's screenshot again, with --mark/--ok/--dim")
    s.add_argument("--last", nargs="?", const=0, type=int,
                   help="screenshot the active capture's recent output (optionally last N lines)")
    s.add_argument("command", nargs=argparse.REMAINDER)
    s.set_defaults(func=cmd_shot)
    s = sub.add_parser("browser", help="open a browser for in-scope login: keeps tokens, paths and screenshots")
    s.add_argument("url", nargs="?", help="where to start (default: the active box)")
    s.add_argument("--allow", action="append", metavar="HOST", help="also let the browser reach HOST (an SSO page)")
    s.add_argument("--headless", action="store_true", help="no window: a look and screenshots, for recon")
    s.add_argument("--for", dest="seconds", type=int, help="close after this many seconds")
    s.add_argument("--proxy", metavar="HOST:PORT", help="send the traffic through a proxy (Burp, ZAP)")
    s.add_argument("--shots", type=int, default=30, help="screenshots at most (default 30)")
    s.add_argument("--by", help="who runs it (default: $PENTRAIL_ACTOR, else you)")
    s.add_argument("--why", help="why it runs, kept with the session")
    s.set_defaults(func=cmd_browser)
    s = sub.add_parser("ingest", help="read a saved tool output file")
    s.add_argument("file"); s.set_defaults(func=cmd_ingest)
    s = sub.add_parser("next", aliases=["suggest"],
                       help="per open port what ran against it, and the scans still missing")
    s.add_argument("host", nargs="?", help="a host other than the active box")
    s.add_argument("--steps", action="store_true",
                   help="the standard enumeration steps per port as commands ('suggest' does this too)")
    s.add_argument("--json", action="store_true", help="the plan as JSON: playbook and coverage steps")
    s.set_defaults(func=cmd_next)
    s = sub.add_parser("round", help="run a round without AI: the not-yet-done steps of 'next', on your go")
    s.add_argument("host", nargs="?", help="a host other than the active box")
    s.add_argument("--skip", help="step numbers to leave out: --skip 3,5")
    s.add_argument("--go", action="store_true", help="run it now without the prompt")
    s.set_defaults(func=cmd_round)
    s = sub.add_parser("step", help='your own steps: step | step add <port|service|web> "<cmd with {t}/{url}/{name}>" | step rm S<id>')
    s.add_argument("action", nargs="?"); s.add_argument("rest", nargs=argparse.REMAINDER)
    s.set_defaults(func=cmd_step)
    s = sub.add_parser("seen", help="already run against a host? seen <host> <tool|nse-script|text>")
    s.add_argument("host"); s.add_argument("what", nargs=argparse.REMAINDER)
    s.set_defaults(func=cmd_seen)
    s = sub.add_parser("trace", help="what ran per host: time, phase, who, capture/shot/ingest, output file")
    s.add_argument("-H", "--host", help="one host"); s.add_argument("-t", "--tool", help="one tool (or script, or text)")
    s.add_argument("--by", help="one actor's commands: pete, a script's name, or 'you'")
    s.add_argument("--sort", choices=["old", "new"], default="old", help="order within each host: old (oldest first, default) or new (newest first)")
    s.add_argument("--json", action="store_true", help="as JSON (no credentials)")
    s.set_defaults(func=cmd_trace)
    s = sub.add_parser("runs", help="rounds and captures: what ran together, newest first")
    s.add_argument("-v", "--verbose", action="store_true", help="each step or command with its outcome")
    s.set_defaults(func=cmd_runs)
    s = sub.add_parser("graph", help="export the record as a graph (Neo4j/BloodHound/Gephi): JSON, GraphML or Cypher")
    s.add_argument("--format", choices=["json", "graphml", "cypher"], default="json", help="output format (default json)")
    s.add_argument("-o", "--output", help="write to a file instead of stdout")
    s.set_defaults(func=cmd_graph)
    s = sub.add_parser("techniques", help="MITRE ATT&CK coverage: techniques tagged on shots, by tactic")
    s.add_argument("--json", action="store_true", help="as JSON")
    s.set_defaults(func=cmd_techniques)
    s = sub.add_parser("gate", help="tester's switch: open a PeTe rule - gate <rule> <off|ask|allow>")
    s.add_argument("rule", help="exploitation, credentialed_enum, vuln_scripts, browser_login or root_commands")
    s.add_argument("value", help="off (= deny), ask or allow")
    s.set_defaults(func=cmd_gate)
    s = sub.add_parser("panic", help="kill switch: stop everything and lock pentrail down until you clear it")
    s.add_argument("--clear", action="store_true", help="lift the halt and let work run again")
    s.add_argument("-m", "--reason", nargs="*", help="why you hit it (recorded)")
    s.set_defaults(func=cmd_panic)
    s = sub.add_parser("runbook", help="what ran, as a script that runs it again through pentrail shot")
    s.add_argument("-H", "--host", help="one host"); s.add_argument("-t", "--tool", help="one tool (or script, or text)")
    s.add_argument("--by", help="one actor's commands: pete, a script's name, or 'you'")
    s.add_argument("--phase", help="one phase: enum, foothold, ...")
    s.add_argument("--ids", help="only these command ids: 3,7,12")
    s.add_argument("-o", "--output", help="write it to this file (default: print it)")
    s.set_defaults(func=cmd_runbook)
    s = sub.add_parser("show", help="the recorded output of one command: show <id> [-n lines]")
    s.add_argument("id"); s.add_argument("-n", "--lines", dest="n", type=int,
                                         help="lines to print (default 200, 0 = all)")
    s.set_defaults(func=cmd_show)
    s = sub.add_parser("repo", help="scan a local repo/folder, report improvements: repo scan <path> | list | report")
    s.add_argument("action", nargs="?", help="scan | list | report")
    s.add_argument("path", nargs="?", help="the folder to scan (or, for 'report', a repo name)")
    s.add_argument("--name", help="name for the report (default: the folder name)")
    s.set_defaults(func=cmd_repo)

    s = sub.add_parser("vector", aliases=["vectors"], help='leads: list | add "<desc>" [-t type] | <status> <id> | rm <id>')
    s.add_argument("action", nargs="?"); s.add_argument("rest", nargs="*")
    s.add_argument("-t", "--type", help="category, e.g. web/sqli/rce/privesc/lateral (any string)")
    s.add_argument("--status", choices=VALID_STATUS, help="list only the leads with this status")
    s.set_defaults(func=cmd_vector)
    s = sub.add_parser("objective", aliases=["objectives"],
                       help='goals (OPPLAN): list | add "<goal>" [-t host] | <active|blocked|met|open|dropped> <id> | rm <id>')
    s.add_argument("action", nargs="?"); s.add_argument("rest", nargs="*")
    s.add_argument("-t", "--host", help="host the objective is on (default: the active box)")
    s.add_argument("--by", help="who set/advanced it (default: $PENTRAIL_ACTOR, else you)")
    s.set_defaults(func=cmd_objective)
    s = sub.add_parser("cred", aliases=["creds"], help="credentials: list | add <user:secret> | rm <n> | users | passwords | hashes | export")
    s.add_argument("action", nargs="?"); s.add_argument("rest", nargs="*"); s.set_defaults(func=cmd_cred)
    s = sub.add_parser("finding", aliases=["findings"], help="findings: list | <vector-id> | \"<title>\" | F01")
    s.add_argument("rest", nargs="*"); s.add_argument("-s", "--severity")
    s.add_argument("--sort", choices=["severity", "asset", "id", "status"], help="order the list (default severity)")
    s.add_argument("--status", help="list only findings with this status (e.g. open, confirmed)")
    s.set_defaults(func=cmd_finding)
    s = sub.add_parser("flag", help="record/list a flag: flag user <value> | flag (list)")
    s.add_argument("name", nargs="?", default=""); s.add_argument("value", nargs="*"); s.set_defaults(func=cmd_flag)
    s = sub.add_parser("set", help="project facts: set <key> <value> | set (list)")
    s.add_argument("key", nargs="?"); s.add_argument("value", nargs="*"); s.set_defaults(func=cmd_set)
    s = sub.add_parser("focus", help="what you are working on now")
    s.add_argument("text", nargs="*"); s.set_defaults(func=cmd_focus)
    s = sub.add_parser("redact", help="your own secrets to never capture: redact add <value...> | list | clear")
    s.add_argument("action"); s.add_argument("rest", nargs="*"); s.set_defaults(func=cmd_redact)

    s = sub.add_parser("hosts", aliases=["map"], help="hosts with ports; one host in detail")
    s.add_argument("ip", nargs="?")
    s.add_argument("--json", action="store_true", help="as JSON: ports, names, web, leads, notes (no credentials)")
    s.set_defaults(func=cmd_hosts)
    s = sub.add_parser("host", help="host add <ip> [name] [os] | own <ip> | rm <ip> | <ip>")
    s.add_argument("action"); s.add_argument("ip", nargs="?")
    s.add_argument("name", nargs="?"); s.add_argument("os", nargs="?"); s.set_defaults(func=cmd_host)
    s = sub.add_parser("names", help="hostnames and subdomains seen in scope")
    s.add_argument("--plain", action="store_true", help="one per line"); s.set_defaults(func=cmd_names)
    s = sub.add_parser("pivot", help="log lateral movement: pivot <from> <to> [--via note]")
    s.add_argument("src"); s.add_argument("dst"); s.add_argument("--via", default=""); s.set_defaults(func=cmd_pivot)
    s = sub.add_parser("report", help="fill 5-report/report.md; --html / --pdf to export")
    s.add_argument("--mask", action="store_true", help="hide credential secrets (for sharing)")
    s.add_argument("--html", action="store_true", help="also write a styled report.html")
    s.add_argument("--pdf", action="store_true", help="also write report.pdf (needs chromium, wkhtmltopdf or pandoc)")
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("hostfile", aliases=["etchosts"],
                       help="/etc/hosts: hostfile add [ip] <name...> | list | rm <name|ip> | clean [--all]")
    s.add_argument("action", nargs="?"); s.add_argument("rest", nargs=argparse.REMAINDER)
    s.set_defaults(func=cmd_hostfile)
    s = sub.add_parser("resolve", help="add /etc/hosts entries (resolve --clean to remove); see hostfile")
    s.add_argument("names", nargs="*"); s.add_argument("--clean", action="store_true",
                   help="remove the /etc/hosts lines pentrail added"); s.set_defaults(func=cmd_resolve)
    sub.add_parser("dir", help="print the current project path").set_defaults(
        func=lambda a: print(require_engagement()))
    s = sub.add_parser("config", help="view or set config")
    s.add_argument("key", nargs="?"); s.add_argument("value", nargs="?"); s.set_defaults(func=cmd_config)
    sub.add_parser("doctor", help="check your environment: installed tools, paths, wordlist").set_defaults(func=cmd_doctor)
    s = sub.add_parser("setup", help="guided install: PATH launcher, missing tools, vpn_dir, shell helper")
    s.add_argument("--vpn-dir", help="set vpn_dir (where your .ovpn files live)")
    s.add_argument("--core-only", action="store_true", help="only core tools, skip the enumeration set")
    s.add_argument("--no-tools", action="store_true", help="do not install any tools")
    s.add_argument("--no-launcher", action="store_true", help="do not install pentrail to /usr/local/bin")
    s.add_argument("--no-shell", action="store_true", help="do not touch your shell rc")
    s.add_argument("--no-ai", action="store_true", help="do not copy the AI layer (PeTe) to ~/.local/share/pentrail")
    s.add_argument("-y", "--yes", action="store_true", help="assume yes (non-interactive)")
    s.add_argument("--dry-run", action="store_true", help="show what would happen, change nothing")
    s.set_defaults(func=cmd_setup)
    s = sub.add_parser("update", aliases=["upgrade"],
                       help="update pentrail: git pull the source repo and reinstall the launcher")
    s.add_argument("--branch", help="pull a specific branch (default: the checked-out one)")
    s.add_argument("--no-install", action="store_true", help="pull only, do not reinstall to /usr/local/bin")
    s.add_argument("-y", "--yes", action="store_true", help="assume yes (non-interactive)")
    s.add_argument("--dry-run", action="store_true", help="show what would happen, change nothing")
    s.set_defaults(func=cmd_update)
    s = sub.add_parser("uninstall", help="undo setup: remove the launcher + shell helper (--config also removes settings)")
    s.add_argument("--config", action="store_true", help="also remove config + VPN state (projects are kept)")
    s.add_argument("--no-launcher", action="store_true", help="keep the launcher in /usr/local/bin")
    s.add_argument("-y", "--yes", action="store_true", help="assume yes (non-interactive)")
    s.add_argument("--dry-run", action="store_true", help="show what would happen, change nothing")
    s.set_defaults(func=cmd_uninstall)
    s = sub.add_parser("ai", aliases=["pete"],
                       help="PeTe, the AI layer for Claude Code: install | status | update | remove | brief")
    s.add_argument("action", nargs="?"); s.add_argument("rest", nargs=argparse.REMAINDER)
    s.set_defaults(func=cmd_ai)
    s = sub.add_parser("help", help="full usage guide (or: pentrail help <command>)")
    s.add_argument("topic", nargs="?"); s.set_defaults(func=None)
    return p

HELP_ALIASES = {"vectors": "vector", "creds": "cred", "findings": "finding", "map": "hosts",
                "objectives": "objective",
                "ls": "list", "connect": "up", "stop": "down", "st": "status", "diag": "check",
                "suggest": "next", "upgrade": "update", "pete": "ai", "etchosts": "hostfile"}

def _dispatch(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "help":
        if args.topic:
            topic = HELP_ALIASES.get(args.topic, args.topic)
            if print_command_detail(topic) or print_command_detail(args.topic):
                return
            parser.parse_args([args.topic, "-h"])   # fall back to argparse help and exit
        print_help_guide(); return
    if not getattr(args, "func", None):
        print_home(); return      # bare 'pentrail' = banner + orientation
    args.func(args)

def main():
    if sys.version_info < (3, 8):
        sys.exit("pentrail needs Python 3.8 or newer (found "
                 f"{sys.version_info.major}.{sys.version_info.minor}).")
    if sys.argv[1:2] in (["ai"], ["pete"]) and sys.argv[2:3] == ["hook"]:   # called by Claude Code: JSON only
        sys.exit(ai_hook_main(sys.argv[3:]))
    if sys.argv[1:2] in (["ai"], ["pete"]) and sys.argv[2:3] == ["statusline"]:   # called by Claude Code: one line
        try:
            raw = "" if sys.stdin.isatty() else sys.stdin.read()
            data = json.loads(raw) if raw.strip() else {}
            print(ai_statusline(data if isinstance(data, dict) else {}))
        except Exception:
            print("PeTe")
        sys.exit(0)
    if len(sys.argv) > 2 and sys.argv[1] == "_termshot":   # auto_shot's picture, in the background
        sys.exit(termshot_main(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == "_hook":       # called by the capture shell
        try:
            sys.exit(hook_main(sys.argv[2:]))
        except KeyboardInterrupt:
            sys.exit(0)
    signal.signal(signal.SIGINT, lambda *_: sys.exit(130))
    warn_if_root()
    # Running inside a capture: bracket our own terminal output with an invisible
    # sentinel (ESC _ ... ESC \) so the capture parser drops it and never re-ingests
    # what you view with pentrail (e.g. 'pentrail log'). Only when stdout is the tty
    # that 'script' records - not when output is piped to a file.
    inside = bool(os.environ.get("PENTRAIL_CAPTURE"))
    wrap = inside and sys.stdout.isatty()
    if wrap:
        try:
            sys.stdout.write(cap_begin()); sys.stdout.flush()
        except OSError:
            wrap = False
    try:
        if inside:
            capture_catchup(quiet=True)       # so lookups include what you just ran
        _dispatch()
    finally:
        if wrap:
            try:
                sys.stdout.write(cap_end()); sys.stdout.flush()
            except OSError:
                pass

if __name__ == "__main__":
    main()
