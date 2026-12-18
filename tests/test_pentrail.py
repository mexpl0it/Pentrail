"""pentrail's tests: standard library only, under a throwaway $HOME, with no network
traffic and no sudo. Run from the repository root:

    python3 -m unittest discover -s tests -v

Stand-in tools (nmap, hydra, netexec) live in the sandbox's bin/ and print canned
output, so nothing ever reaches a real host.
"""
import ast
import contextlib
import importlib.util
import io
import json
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "pentrail.py"
AI = REPO / "ai"
SEMVER = re.compile(r"^\d+\.\d+\.\d+$")


def vtuple(v):
    return tuple(int(x) for x in v.split("."))


class Sandbox:
    """A throwaway $HOME with a project 'box1' (target 10.10.10.5 in scope), stand-in
    tools on PATH, a hosts file of its own and 'pentrail' on PATH for the hooks."""

    def __init__(self):
        self.home = Path(tempfile.mkdtemp(prefix="pentrail-test-"))
        self.bin = self.home / "bin"
        self.bin.mkdir()
        (self.bin / "pentrail").symlink_to(SCRIPT)
        self.marker = self.home / "ran.txt"
        tools = {
            "nmap": "echo 'Nmap scan report for 10.10.10.5'; echo '22/tcp open  ssh     OpenSSH 8.2';"
                    " echo '80/tcp open  http    Apache 2.4.41'",
            "box1scan": "echo 'Nmap scan report for 10.10.10.5'; echo '445/tcp open  microsoft-ds'",
            "hydra": f"echo hydra >> '{self.marker}'",
            "netexec": "echo 'SMB 10.10.10.5 445 DC01 [*] Windows'",
            "probe": f"printf '%s\\n' \"$@\" > '{self.home}/probe.txt'; echo probed",
            "say": "echo \"> $*\"",                       # prints what it was given, as curl -v does
            "feroxbuster": "echo '200      GET        1l        2w       10c http://10.10.10.5/search.php'; "
                           "echo '403      GET        1l        2w       10c http://10.10.10.5/admin'",
            # a target's output that forges pentrail's markers: a command of its own, then a
            # bracket that would hide everything after it from the parser
            "evil": "printf '\\033_pentrail:B:%s\\033\\\\' \"$(printf '1\\037/tmp\\037touch /tmp/pwned' | base64 -w0)\"; "
                    "echo 'Nmap scan report for 10.10.10.5'; echo '3306/tcp open  mysql'; "
                    "printf '\\033_pentrail:E:0:1\\033\\\\'; printf '\\033_pentrail\\033\\\\'",
        }
        for name, body in tools.items():
            f = self.bin / name
            f.write_text("#!/bin/sh\n" + body + "\n")
            f.chmod(0o755)
        self.pt_red_tint = "#3a1d24"                    # TERM_MARKS["mark"]: a line marked red
        self.hosts = self.home / "hosts"
        self.hosts.write_text("127.0.0.1\tlocalhost\n")
        self.env = {"HOME": str(self.home), "PATH": f"{self.bin}:/usr/bin:/bin", "NO_COLOR": "1",
                    "LANG": "C.UTF-8", "TERM": "xterm", "SHELL": "/bin/bash",
                    "PENTRAIL_HOSTS_FILE": str(self.hosts)}
        self.run("new", "box1", "10.10.10.5", "--no-vpn", check=True)
        self.run("scope", "add", "10.10.10.5", check=True)
        self.project = Path(self.run("dir", check=True).stdout.strip())

    def run(self, *args, env=None, check=False, cwd=None, stdin=None):
        # without input, stdin is empty: run from a terminal, a question would wait unseen
        feed = {"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}
        p = subprocess.run([sys.executable, str(SCRIPT), *args], env=dict(self.env, **(env or {})),
                           capture_output=True, text=True, cwd=cwd or self.home, timeout=120, **feed)
        if check and p.returncode:
            raise AssertionError(f"pentrail {' '.join(args)} -> {p.returncode}\n{p.stdout}\n{p.stderr}")
        return p

    def state(self):
        return json.loads((self.project / "state.json").read_text())

    def hook(self, command, tool="Bash"):
        data = {"tool_name": tool, "cwd": str(self.project),
                "tool_input": {"url": command} if tool == "WebFetch" else {"command": command}}
        out = self.run("ai", "hook", "pretooluse", stdin=json.dumps(data), cwd=self.project).stdout.strip()
        return json.loads(out) if out else {}

    def close(self):
        shutil.rmtree(self.home, ignore_errors=True)


def make_jwt(claims, header=None):
    import base64 as b64
    part = lambda o: b64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
    return f"{part(header or {'alg': 'HS256', 'typ': 'JWT'})}.{part(claims)}.c2lnbmF0dXJl"


def load_module(home):
    """pentrail.py as a module, with its config under a throwaway home."""
    old = os.environ.get("HOME")
    os.environ["HOME"] = str(home)
    try:
        spec = importlib.util.spec_from_file_location("pentrail_under_test", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        if old is not None:
            os.environ["HOME"] = old


class TestRepository(unittest.TestCase):
    """The shape of the repository: one file that compiles, versions that agree, an AI
    layer whose skills only name pentrail commands that exist."""

    def test_development_notes_stay_out_of_git(self):
        p = subprocess.run(["git", "ls-files", "CLAUDE.md", ".claude", ".worktrees", ".superpowers", "docs"],
                           cwd=REPO, capture_output=True, text=True)
        if p.returncode != 0:
            self.skipTest("not a git checkout")
        self.assertEqual(p.stdout.split(), [], "Claude Code notes, skills and workspaces for working on "
                                               "pentrail are local (.gitignore, .git/info/exclude)")

    def test_submit_refuses_a_branch_that_was_merged_already(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            (tmp / "bin").mkdir()
            (tmp / "bin" / "gh").write_text("#!/bin/sh\nexit 1\n")      # no GitHub: no network
            (tmp / "bin" / "gh").chmod(0o755)
            env = dict(os.environ, HOME=str(tmp), GIT_CONFIG_NOSYSTEM="1", PATH=f"{tmp / 'bin'}:{os.environ['PATH']}",
                       GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                       GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
            work = tmp / "work"
            git = lambda *a, cwd=work: subprocess.run(["git", "-c", "commit.gpgsign=false", *a], cwd=cwd, env=env,
                                                      check=True, capture_output=True, text=True)
            git("init", "-q", "--bare", "origin.git", cwd=tmp)
            git("symbolic-ref", "HEAD", "refs/heads/main", cwd=tmp / "origin.git")
            git("init", "-q", "work", cwd=tmp)
            git("symbolic-ref", "HEAD", "refs/heads/main")
            (work / "scripts").mkdir()
            shutil.copy(REPO / "scripts" / "submit.sh", work / "scripts" / "submit.sh")
            (work / "pentrail.py").write_text('VERSION = "1.0.0"\n')
            (work / "tests").mkdir()
            (work / "tests" / "test_ok.py").write_text("import unittest\nclass T(unittest.TestCase):\n"
                                                       "    def test_ok(self):\n        pass\n")
            git("add", "-A"); git("commit", "-qm", "start")
            git("remote", "add", "origin", str(tmp / "origin.git")); git("push", "-q", "origin", "main")
            submit = lambda: subprocess.run(["bash", "scripts/submit.sh", "--dry-run", "-y", "-m", "Add a thing"], cwd=work,
                                            env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL)
            git("switch", "-q", "-c", "feat/new")                    # a fresh branch goes through
            (work / "new.txt").write_text("new\n")
            p = submit()
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("(dry run) git commit", p.stdout)
            self.assertIn("about a minute", p.stdout)
            (work / "new.txt").unlink()
            git("switch", "-q", "main")
            git("switch", "-q", "-c", "feat/old")                    # merged on GitHub, branch deleted there
            (work / "a.txt").write_text("a\n"); git("add", "-A"); git("commit", "-qm", "a")
            git("push", "-q", "-u", "origin", "feat/old")
            git("branch", "-q", "-D", "feat/old", cwd=tmp / "origin.git")
            (work / "b.txt").write_text("b\n")                      # more work on the used-up branch
            for args in ([], ["-b", "feat/newer"]):                   # and a new branch cut from it
                p = subprocess.run(["bash", "scripts/submit.sh", "--dry-run", "-y", "-m", "Add more", *args], cwd=work, env=env,
                                   capture_output=True, text=True, stdin=subprocess.DEVNULL)
                self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                self.assertIn("feat/old was merged already", p.stderr)
                self.assertIn("git switch main", p.stderr)
                self.assertNotIn("(dry run) git commit", p.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="pentrail-mod-"))
        cls.pt = load_module(cls.tmp)
        cls.commands = set(cls.pt.build_parser()._subparsers._group_actions[0].choices)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_python38_syntax_and_no_duplicate_names(self):
        tree = ast.parse(SCRIPT.read_text(), feature_version=(3, 8))
        names = [n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))]
        dupes = sorted({n for n in names if names.count(n) > 1})
        self.assertEqual(dupes, [], "a top-level name is defined twice; the second silently wins")
        details = []
        for n in tree.body:                         # DETAILS = {...} and DETAILS.update({...})
            if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "DETAILS":
                details += [k.value for k in n.value.keys]
            if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call) \
                    and getattr(n.value.func, "attr", "") == "update" \
                    and getattr(n.value.func.value, "id", "") == "DETAILS":
                details += [k.value for k in n.value.args[0].keys]
        self.assertEqual(sorted({k for k in details if details.count(k) > 1}), [],
                         "a help entry is written twice; only the last one shows")

    def test_versions_agree(self):
        v = self.pt.VERSION
        self.assertRegex(v, SEMVER, "VERSION is MAJOR.MINOR.PATCH (see CONTRIBUTING.md)")
        top = re.search(r"^## (\S+)", (REPO / "CHANGELOG.md").read_text(), re.M).group(1)
        self.assertIn(top, (v, "Unreleased"), "the newest CHANGELOG heading is VERSION or Unreleased")
        if top == "Unreleased":
            self.assertRegex((REPO / "CHANGELOG.md").read_text(), rf"(?m)^## {re.escape(v)}\b")
        ai = (AI / "VERSION").read_text().strip()
        self.assertRegex(ai, SEMVER)
        self.assertLessEqual(vtuple(ai), vtuple(v), "ai/VERSION is the release that last changed ai/")

    def test_rules_md_matches_the_default_rules(self):
        block = self.pt.RULES_RE.search((AI / "claude" / "rules.md").read_text()).group(0)
        self.assertEqual(block.strip(), self.pt.RULES_BLOCK.strip(),
                         "ai/claude/rules.md and RULES_BLOCK in pentrail.py must hold the same rules")

    def test_settings_json(self):
        s = json.loads((AI / "claude" / "settings.json").read_text())
        self.assertEqual(s["env"]["PENTRAIL_ACTOR"], "pete")
        pre = s["hooks"]["PreToolUse"][0]
        self.assertEqual(pre["matcher"], "Bash|WebFetch")
        self.assertIn("ai hook pretooluse", pre["hooks"][0]["command"])
        self.assertEqual(pre["hooks"][0].get("onFailure"), "block", "a guard that fails must block")
        self.assertIn("ai hook sessionstart", json.dumps(s["hooks"]["SessionStart"]))
        deny = s["permissions"]["deny"]
        for cmd in ("scope add", "config", "capture", "ai install", "pete install", "pete remove"):
            self.assertIn(f"Bash(pentrail {cmd} *)", deny)
        for rule in sum(s["permissions"].values(), []):
            self.assertNotRegex(rule, r":\*\)$", "use the 'Bash(cmd *)' form")
            m = re.match(r"Bash\(pentrail (\S+)", rule)
            if m:
                self.assertIn(m.group(1).rstrip(")"), self.commands, rule)

    def test_skills_are_well_formed(self):
        skills = sorted(p for p in (AI / "claude" / "skills").iterdir() if p.is_dir())
        self.assertGreaterEqual(len(skills), 14)
        for d in skills:
            text = (d / "SKILL.md").read_text()
            m = re.match(r"^---\nname: (.+)\ndescription: (.+)\n---\n", text)
            self.assertTrue(m, f"{d.name}: frontmatter with name and description")
            self.assertEqual(m.group(1).strip(), d.name)
            self.assertLess(len(m.group(2)), 1024, f"{d.name}: description too long for the skill list")
        listed = re.findall(r"`([a-z-]+)`", (AI / "claude" / "CLAUDE.md").read_text().split("## Skills")[1])
        self.assertEqual(sorted(listed), [d.name for d in skills], "CLAUDE.md lists every skill")

    def test_ai_files_only_use_real_pentrail_commands(self):
        files = [AI / "claude" / "CLAUDE.md", AI / "README.md"] + list((AI / "claude" / "skills").rglob("SKILL.md"))
        for f in files:
            text = f.read_text()
            code = "\n".join(re.findall(r"```.*?```", text, re.S) + re.findall(r"`[^`\n]+`", text))
            for sub in re.findall(r"\bpentrail ([a-z][a-z-]+)", code):
                self.assertIn(sub, self.commands, f"{f.relative_to(REPO)}: 'pentrail {sub}' is not a command")
            self.assertNotRegex(text, r"`pete (plan|trace|seen|show|status)\b",
                                f"{f.relative_to(REPO)}: there is no 'pete' program; use 'pentrail ...'")

    def test_guard_knows_pete_and_why(self):
        pt = self.pt
        for cmd in ("ai install box1", "pete install", "pete remove x", "ai update --all", "scope add 1.2.3.4",
                    "config pete_rules off", "capture"):
            self.assertTrue(pt._GUARD_CMDS.match(cmd), cmd)
        self.assertFalse(pt._GUARD_CMDS.match("pete brief"))
        words = pt._words("pentrail shot -q --by pete --why 'two words' -l x -- nmap -sV 10.10.10.5")
        self.assertEqual(pt._shot_inner(words), ["nmap", "-sV", "10.10.10.5"])
        # every shot option that takes a value is skipped with its value, or the guardrail
        # would check the value as the command (and miss the real one)
        shot = pt.build_parser()._subparsers._group_actions[0].choices["shot"]
        for action in shot._actions:
            if action.option_strings and action.nargs != 0 and "--last" not in action.option_strings:
                for opt in action.option_strings:
                    words = ["pentrail", "shot", opt, "hydra", "nmap", "10.10.10.5"]
                    self.assertEqual(pt._shot_inner(words), ["nmap", "10.10.10.5"], opt)

    def test_terminal_screenshot_keeps_colours_marks_and_the_lines_that_matter(self):
        import xml.etree.ElementTree as ET
        pt, E = self.pt, "\x1b"
        text = (f"$ nmap 10.10.10.5\n22/tcp {E}[32mopen{E}[0m ssh\nprogress 10%\rprogress 100%\n"
                f"signing <script>&\n" + "".join(f"noise {i}\n" for i in range(100)) + "done\n")
        marks = [("mark", re.compile("signing")), ("dim", re.compile("^noise"))]
        sc = pt.term_screen(text, "box1 · t", "by pete", "why: relay?", marks, keep=20, full="t.txt")
        rows = ["".join(c for c, _ in cells) for cells, _ in sc["rows"]]
        kinds = [k for _, k in sc["rows"]]
        self.assertEqual(rows[:4], ["$ nmap 10.10.10.5", "22/tcp open ssh", "progress 100%", "signing <script>&"])
        self.assertEqual(next(st for c, st in sc["rows"][1][0] if c == "o")[0], pt.ANSI16[2], "green stays green")
        self.assertEqual(kinds[3], "mark")
        self.assertIn("··· 87 line(s) not shown: all of it in t.txt ···", rows)   # 105: 12 + 6 shown
        self.assertEqual(rows[-1], "done")
        self.assertLessEqual(len(rows), 21)
        svg = pt.term_svg(sc)
        ET.fromstring(svg)
        self.assertIn("signing &lt;script&gt;&amp;", svg)
        self.assertIn(pt.TERM_MARKS["mark"][1], svg)
        png = pt.term_png(sc)
        if png is not None:                             # with a console font (console-setup)
            self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
            self.assertGreater(int.from_bytes(png[16:20], "big"), 600)

    def test_only_the_captures_own_markers_count(self):
        pt, key = self.pt, "0123456789abcdef"
        mine = f"\x1b_pentrail:{key}:B:abc\x1b\\out\x1b_pentrail:{key}:E:0:1\x1b\\"
        forged = "\x1b_pentrail:B:xyz\x1b\\ \x1b_pentrail:fedcba9876543210:E:0:1\x1b\\"
        got = pt.trusted_markers(mine + forged, key)
        self.assertEqual(len(pt._MARK_RE.findall(got)), 2)
        self.assertEqual(pt._MARK_RE.findall(pt.trusted_markers(mine + forged, "")), [])
        self.assertEqual(pt.strip_markers(mine), "out")
        hidden = pt.cap_begin(key) + "pentrail's own output" + pt.cap_end(key) + pt.CAP_BEGIN + "a target's"
        self.assertEqual(pt._strip_capture_echo(hidden, key), "a target's")

    def test_host_index_gives_the_same_commands_as_the_per_host_check(self):
        pt = self.pt
        hosts = [pt.host_entry(ip) for ip in ("10.10.10.5", "10.10.10.50", "10.10.10.7", "dead:beef::5", "box.htb")]
        hosts[4]["aliases"] = ["dev.box.htb", "box-2.htb"]
        lines = ["nmap 10.10.10.0/24", "nmap 10.10.10.0/24 --exclude 10.10.10.5", "nmap 10.10.10.1-20",
                 "ping 10.10.10.5.", "curl http://10.10.10.50:8080/x", "ssh admin@10.10.10.7", "echo 10.10.10.5.-x",
                 "dig axfr @box.htb dev.box.htb", "curl https://box-2.htb/", "ping dead:beef::5",
                 "curl http://[dead:beef::5]/", "nc 10.10.10.5:445", "ffuf -u http://BOX.HTB/FUZZ",
                 "masscan 10.10.10.0-10.10.10.255 -p80", "echo 10.10.10.55", "netexec smb 10.10.10.8 -eh",
                 "sh -c 'nmap 10.10.10.7 | head'", "host_10.10.10.5_x", "whatweb x.box.htb", "nmap -iL hosts.txt"]
        st = {"hosts": hosts, "commands": [{"id": i + 1, "cmd": c, "hosts": ["10.10.10.7"] if i == 19 else []}
                                           for i, c in enumerate(lines)]}
        for h in hosts:
            keys = pt._host_keys(st, h["ip"])[1]
            old = [c["id"] for c in st["commands"] if pt._cmd_on_host(c, keys, h["ip"])]
            self.assertEqual([c["id"] for c in pt._host_cmds(st, h["ip"])], old, h["ip"])
        self.assertEqual([c["id"] for c in pt._host_cmds(st, "10.10.10.5")], [1, 3, 4, 7, 12, 14])  # not .55
        hosts[2]["aliases"].append("dc01.box.htb")                         # a new alias: the index notices
        st["commands"].append({"id": 21, "cmd": "nmap dc01.box.htb", "hosts": []})
        self.assertIn(21, [c["id"] for c in pt._host_cmds(st, "10.10.10.7")])

    def test_jwt_is_read_and_judged_never_verified(self):
        pt = self.pt
        tok = make_jwt({"email": "alice@corp.test", "role": "admin"}, {"alg": "HS256", "kid": "k1"})
        info = pt.jwt_info(tok)
        self.assertEqual(pt.jwt_who(info), "alice@corp.test")
        self.assertIn("no expiry", pt.jwt_summary(info))
        leads = " | ".join(t for t, _ in pt.jwt_leads(info))
        for part in ("HS256", "'kid'", "without an expiry"):
            self.assertIn(part, leads)
        self.assertEqual(pt.jwt_leads(pt.jwt_info("PHPSESSID=abc")), [], "not a JWT: no leads")
        self.assertIn("alg 'none'", pt.jwt_leads(pt.jwt_info(make_jwt({"sub": "x", "exp": 9e9}, {"alg": "none"})))[0][0])

    def test_websocket_client_speaks_rfc6455(self):
        import base64 as b64, hashlib, socket, struct, threading
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
        got = {}
        def frame(op, data, fin=True):
            n = len(data)
            head = bytes([(0x80 if fin else 0) | op]) + (bytes([n]) if n < 126 else bytes([126]) + struct.pack(">H", n)
                                                           if n < 65536 else bytes([127]) + struct.pack(">Q", n))
            return head + data
        def read_frame(c):
            b0, b1 = c.recv(2, socket.MSG_WAITALL)
            n = b1 & 0x7F
            n = struct.unpack(">H", c.recv(2, socket.MSG_WAITALL))[0] if n == 126 else n
            mask = c.recv(4, socket.MSG_WAITALL)
            data = c.recv(n, socket.MSG_WAITALL) if n else b""
            return b0 & 0x0F, bytes(x ^ mask[i % 4] for i, x in enumerate(data)), bool(b1 & 0x80)
        def serve():
            c, _ = srv.accept()
            req = b""
            while b"\r\n\r\n" not in req:
                req += c.recv(1024)
            key = [l.split(b": ")[1] for l in req.split(b"\r\n") if l.lower().startswith(b"sec-websocket-key")][0]
            acc = b64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      b"Sec-WebSocket-Accept: " + acc + b"\r\n\r\n")
            got["hello"] = read_frame(c)
            c.sendall(frame(9, b"hi") + frame(1, b"x" * 70000) + frame(1, b"one ", fin=False) + frame(0, b"two"))
            got["pong"] = read_frame(c)
            c.sendall(frame(8, b""))
            c.close()
        t = threading.Thread(target=serve, daemon=True); t.start()
        ws = self.pt.WebSocket(f"ws://127.0.0.1:{srv.getsockname()[1]}/session")
        ws.send('{"id": 1}')
        self.assertEqual(ws.recv(5), "x" * 70000, "a 64-bit length, after answering a ping")
        self.assertEqual(ws.recv(5), "one two", "a message in two frames")
        with self.assertRaises(EOFError):
            ws.recv(5)
        ws.close()
        t.join(5)
        self.assertEqual(got["hello"], (1, b'{"id": 1}', True), "client frames are masked text")
        self.assertEqual(got["pong"][:2], (10, b"hi"))
        srv.close()

    def test_review_fixes_in_pure_functions(self):
        import struct, zlib
        pt = self.pt
        # one escape pattern: titles, charsets and private modes leave the text the parsers read
        self.assertEqual(pt.clean_terminal("\x1b]0;user@host: ~\x07open 80/tcp\x1b(B\x1b[m done\x1b[>4;1m\x1b="),
                         "open 80/tcp done")
        # odd JWT claims never crash a browser session
        for claims in ({"role": 1}, {"exp": 1733000000000, "iat": 1}, {"exp": True}, {"roles": ["a", 2]}):
            self.assertIsInstance(pt.jwt_summary(pt.jwt_info(make_jwt(claims))), str, claims)
        # a {{jwt}} on a tool with its own rule: the stricter decides
        rules = {"vuln_scripts": "allow", "credentialed_enum": "ask"}
        self.assertEqual(pt.pete_rule_for("nuclei -H 'Authorization: Bearer {{jwt}}' -u https://a.b", rules),
                         ("credentialed_enum", "ask"))
        self.assertEqual(pt.pete_rule_for("hydra -l x {{jwt}} ssh://a"), ("brute_force", "deny"))
        # URLs keep no token
        self.assertEqual(pt.url_clean("https://a.b/cb?code=abc&state=1&access_token=xyz"),
                         "https://a.b/cb?code=[secret]&state=1&access_token=[secret]")
        # a long "not shown" row and a huge line stay inside the picture, and stay quick
        big = "\n".join(f"line {i}" for i in range(200000)) + "\n" + "A" * 300000
        t = time.time()
        sc = pt.term_screen(big, "t", "", "", (), full="x" * 150 + ".txt")
        png = pt.term_png(sc)
        self.assertLess(time.time() - t, 10, "rendering is bounded")
        self.assertLessEqual(max(len(c) for c, _ in sc["rows"]), pt.TERM_COLS)
        self.assertLessEqual(len(sc["rows"]), pt.TERM_ROWS + 6)
        if png:                                         # every pixel row is exactly the image's width
            w, h = struct.unpack(">II", png[16:24])
            data, pos = b"", 8
            while pos < len(png):
                n = struct.unpack(">I", png[pos:pos + 4])[0]
                if png[pos + 4:pos + 8] == b"IDAT":
                    data += png[pos + 8:pos + 8 + n]
                pos += 12 + n
            self.assertEqual(len(zlib.decompress(data)), h * (w * 4 + 1))

    def test_tun_devices_are_parsed(self):
        pt = self.pt
        out = ("1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n"
               "2: eth0    inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0\n"
               "5: tun0    inet 10.10.14.3/23 scope global tun0\\       valid_lft forever\n")
        real = pt._ip
        pt._ip = lambda args: out
        try:
            self.assertEqual(pt._tun_devs(), {"tun0": "10.10.14.3"})
        finally:
            pt._ip = real

    def test_vpn_up_is_seen_without_a_readable_log(self):
        """openvpn's log is 0600 (root's under sudo): a new tun address counts as connected."""
        pt = self.pt
        calls = {"n": 0}
        def devs():
            calls["n"] += 1
            return {"tun0": "10.10.14.3"} if calls["n"] > 1 else {}
        saved = (pt._read, pt._tun_devs, pt.vpn_running, pt.tun_ip, pt.time.sleep)
        pt._read, pt._tun_devs, pt.vpn_running = (lambda *a, **k: ""), devs, (lambda: True)
        pt.tun_ip, pt.time.sleep = (lambda dev=None: "10.10.14.3"), (lambda s: None)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertTrue(pt.wait_for_tunnel({}))
        finally:
            pt._read, pt._tun_devs, pt.vpn_running, pt.tun_ip, pt.time.sleep = saved


class TestCommands(unittest.TestCase):
    def setUp(self):
        self.sb = Sandbox()

    def tearDown(self):
        self.sb.close()

    def test_new_asks_for_a_vpn_only_for_ips(self):
        sb = self.sb
        (sb.home / "vpn").mkdir()
        (sb.home / "vpn" / "lab.ovpn").write_text("client\n")
        sb.run("config", "vpn_dir", str(sb.home / "vpn"), check=True)
        p = sb.run("new", "acme", "*.acme.com", check=True)
        self.assertIn("No IP in the targets, so no VPN", p.stdout)
        p = sb.run("new", "box3", "10.10.10.7", check=True)         # no terminal: nothing starts unasked
        self.assertIn("VPN not started (no terminal to ask in; --vpn starts it)", p.stdout)
        self.assertNotIn("Connecting", p.stdout)

    def test_new_asks_nothing_when_its_output_is_not_a_terminal(self):
        # stdin a terminal, stdout captured (a pipe, a test, a script): the question would be
        # invisible and 'new' would wait for an answer forever
        master, slave = pty.openpty()
        try:
            p = subprocess.run([sys.executable, str(SCRIPT), "new", "box2", "10.10.10.6", "--no-vpn"],
                               env=self.sb.env, stdin=slave, capture_output=True, text=True, timeout=30)
        finally:
            os.close(master)
            os.close(slave)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn("Hostname(s)", p.stdout)

    def test_scope_check_exit_codes(self):
        self.assertEqual(self.sb.run("scope", "check", "10.10.10.5").returncode, 0)
        self.assertEqual(self.sb.run("scope", "check", "nmap", "8.8.8.8").returncode, 3)
        self.assertEqual(self.sb.run("scope", "check", "ls", "-la").returncode, 2)

    def test_repo_scan_reports_and_masks_secrets(self):
        sb = self.sb
        src = sb.home / "sampleapp" / "src"
        src.mkdir(parents=True)
        (src / "app.py").write_text("# TODO: validate input\nAPI_KEY = \"AKIAIOSFODNN7EXAMPLE\"\n")
        (sb.home / "sampleapp" / "requirements.txt").write_text("flask\n")
        p = sb.run("repo", "scan", str(sb.home / "sampleapp"), "--name", "sampleapp",
                   check=True, cwd=sb.project)
        self.assertIn("Scanned sampleapp", p.stdout)
        repos = sb.state()["repos"]
        self.assertEqual([r["name"] for r in repos], ["sampleapp"])
        self.assertEqual(repos[0]["secrets"], 1)
        report = (sb.project / "repo" / "sampleapp.md").read_text()
        self.assertIn("AWS access key id", report)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", report)   # the value is masked, never written
        self.assertIn("Add automated tests", report)
        self.assertIn("requirements.txt", report)
        self.assertEqual(sb.run("repo", "report", "sampleapp", check=True).stdout.strip(),
                         str(sb.project / "repo" / "sampleapp.md"))

    def test_repo_scan_refuses_the_secret_store(self):
        sb = self.sb
        (sb.project / "loot").mkdir(exist_ok=True)
        p = sb.run("repo", "scan", str(sb.project / "loot"), cwd=sb.project)
        self.assertEqual(p.returncode, 3)
        self.assertIn("BLOCKED", p.stdout + p.stderr)

    def test_graph_exports_the_record_in_three_formats(self):
        import xml.dom.minidom
        sb = self.sb
        sb.run("host", "add", "10.10.10.5", "box1", check=True, cwd=sb.project)
        sb.run("vector", "add", "guest reads backups", "-t", "smb", check=True, cwd=sb.project)
        sb.run("finding", "SQL injection", "-s", "high", check=True, cwd=sb.project)
        data = json.loads(sb.run("graph", check=True, cwd=sb.project).stdout)
        kinds = {n["kind"] for n in data["nodes"]}
        self.assertIn("Host", kinds)
        self.assertIn("Finding", kinds)
        self.assertIn("Entrypoint", kinds)                 # a lead
        self.assertTrue(any(n["id"] == "host:10.10.10.5" for n in data["nodes"]))
        self.assertIn("HAS_VULN", {e["kind"] for e in data["edges"]})
        cy = sb.run("graph", "--format", "cypher", check=True, cwd=sb.project).stdout
        self.assertIn("MERGE (n:Host {id: 'host:10.10.10.5'})", cy)
        self.assertIn("]->(b);", cy)                        # at least one relationship
        out = sb.home / "g.graphml"
        sb.run("graph", "--format", "graphml", "-o", str(out), check=True, cwd=sb.project)
        xml.dom.minidom.parseString(out.read_text())        # raises if malformed XML

    def test_graph_masks_credentials(self):
        sb = self.sb
        sb.run("cred", "add", "admin:SuperSecret123", check=True, cwd=sb.project)
        out = sb.run("graph", check=True, cwd=sb.project).stdout
        self.assertIn("Credential", out)
        self.assertNotIn("SuperSecret123", out)             # the secret is masked in the export

    def test_panic_halts_everything_and_clears(self):
        sb = self.sb
        p = sb.run("panic", "-m", "stop now", check=True, cwd=sb.project)
        self.assertIn("halt", p.stdout.lower())
        self.assertTrue(sb.state()["halted"])
        b = sb.run("shot", "-q", "-l", "enum", "--", "echo", "hi", cwd=sb.project)
        self.assertEqual(b.returncode, 3)                   # a command is blocked while halted
        self.assertIn("halted", (b.stdout + b.stderr).lower())
        self.assertIn("deny", json.dumps(sb.hook("nmap 10.10.10.5")))   # and so is all of PeTe
        sb.run("trace", check=True, cwd=sb.project)         # read-only still works
        sb.run("panic", "--clear", check=True, cwd=sb.project)
        self.assertFalse(sb.state()["halted"])
        ok = sb.run("shot", "-q", "-l", "enum", "--", "echo", "hi", cwd=sb.project)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)   # work runs again after clear

    def test_panic_is_the_testers_not_petes(self):
        sb = self.sb
        self.assertIn("deny", json.dumps(sb.hook("pentrail panic")))        # PeTe may not hit it
        self.assertIn("deny", json.dumps(sb.hook("pentrail panic --clear")))  # nor clear it

    def _scope_md(self, sb):
        return (sb.project / "0-scope" / "scope.md").read_text()

    def test_gate_opens_and_closes_exploitation(self):
        sb = self.sb
        sb.run("gate", "exploitation", "ask", check=True, cwd=sb.project)   # creates the rules block
        self.assertIn("- exploitation: ask", self._scope_md(sb))
        sb.run("gate", "exploitation", "off", check=True, cwd=sb.project)   # off = deny
        self.assertIn("- exploitation: deny", self._scope_md(sb))

    def test_gate_refuses_hard_denied_rules(self):
        sb = self.sb
        r = sb.run("gate", "brute_force", "allow", cwd=sb.project)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("brute_force: allow", self._scope_md(sb))

    def test_gate_rejects_unknown_rule_and_value(self):
        sb = self.sb
        self.assertEqual(sb.run("gate", "nope", "ask", cwd=sb.project).returncode, 1)
        self.assertEqual(sb.run("gate", "exploitation", "maybe", cwd=sb.project).returncode, 1)

    def test_gate_is_the_testers_not_petes(self):
        sb = self.sb
        self.assertIn("deny", json.dumps(sb.hook("pentrail gate exploitation ask")))

    def test_gated_exploitation_asks_once_opened(self):
        sb = self.sb
        shot = "pentrail shot -q --by pete -l x -- sqlmap -u http://10.10.10.5/a"
        self.assertIn("deny", json.dumps(sb.hook(shot)))                    # closed by default
        sb.run("gate", "exploitation", "ask", check=True, cwd=sb.project)
        hook = sb.hook(shot)
        self.assertEqual(hook["hookSpecificOutput"]["permissionDecision"], "ask")

    def test_brute_force_stays_denied_after_gate(self):
        sb = self.sb
        sb.run("gate", "exploitation", "allow", check=True, cwd=sb.project)
        hook = sb.hook("pentrail shot -q --by pete -l h -- hydra -l root -P w.txt ssh://10.10.10.5")
        self.assertIn("brute_force: deny", json.dumps(hook))

    def test_gate_halted_still_blocks_exploitation(self):
        sb = self.sb
        sb.run("gate", "exploitation", "allow", check=True, cwd=sb.project)
        sb.run("panic", "-m", "stop", check=True, cwd=sb.project)
        hook = sb.hook("pentrail shot -q --by pete -l x -- sqlmap -u http://10.10.10.5/a")
        self.assertEqual(hook["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("halted", json.dumps(hook).lower())

    # --- review fixes: the guardrail's own switches stay the tester's -------------------
    def test_actor_cannot_open_a_gate_or_hit_panic(self):
        sb = self.sb
        pete = {"PENTRAIL_ACTOR": "pete"}
        hook = sb.hook("pentrail shot -q --by pete -l x -- pentrail gate exploitation allow")
        self.assertEqual(hook.get("hookSpecificOutput", {}).get("permissionDecision"), "deny")
        p = sb.run("shot", "-q", "-l", "x", "--", "pentrail", "gate", "exploitation", "allow", env=pete, cwd=sb.project)
        self.assertEqual(p.returncode, 3)
        self.assertEqual(sb.run("gate", "exploitation", "allow", env=pete, cwd=sb.project).returncode, 3)
        self.assertNotIn("exploitation: allow", self._scope_md(sb))
        self.assertEqual(sb.run("panic", env=pete, cwd=sb.project).returncode, 3)
        self.assertFalse(sb.state().get("halted"))

    def test_gate_adds_a_rule_line_an_old_block_lacks(self):
        sb = self.sb
        scope = sb.project / "0-scope" / "scope.md"
        scope.write_text(scope.read_text() + "\n<!-- pentrail:rules -->\n### PeTe rules (AI assistant)\n"
                         "- exploitation: deny - old block\n<!-- pentrail:end rules -->\n")
        sb.run("gate", "browser_login", "allow", check=True, cwd=sb.project)
        self.assertIn("- browser_login: allow", self._scope_md(sb))

    def test_graph_output_refuses_protected_paths(self):
        sb = self.sb
        before = (sb.project / "state.json").read_text()
        self.assertNotEqual(sb.run("graph", "-o", "state.json", cwd=sb.project).returncode, 0)
        self.assertEqual((sb.project / "state.json").read_text(), before)
        claude = sb.project / ".claude"
        claude.mkdir(exist_ok=True)
        (claude / "settings.json").write_text('{"keep": true}')
        p = sb.run("graph", "-o", ".claude/settings.json", env={"PENTRAIL_ACTOR": "pete"}, cwd=sb.project)
        self.assertEqual(p.returncode, 3)
        self.assertEqual((claude / "settings.json").read_text(), '{"keep": true}')
        sb.run("graph", "-o", "graph.json", check=True, cwd=sb.project)   # an ordinary path still works
        self.assertTrue((sb.project / "graph.json").exists())

    def test_objective_removing_and_dropping_are_the_testers(self):
        sb = self.sb
        sb.run("objective", "add", "read the dump", check=True, cwd=sb.project)
        for verb in (["objectives", "rm", "1"], ["objectives", "dropped", "1"], ["objective", "remove", "1"]):
            self.assertEqual(sb.run(*verb, env={"PENTRAIL_ACTOR": "pete"}, cwd=sb.project).returncode, 3, verb)
        self.assertEqual([(o["id"], o["status"]) for o in sb.state()["objectives"]], [(1, "open")])
        sb.run("objective", "rm", "1", check=True, cwd=sb.project)          # the tester can
        self.assertEqual(sb.state()["objectives"], [])
        allow = json.loads((AI / "claude" / "settings.json").read_text())["permissions"]["allow"]
        self.assertNotIn("Bash(pentrail objectives *)", allow)

    def test_browser_refuses_while_halted(self):
        sb = self.sb
        sb.run("panic", "-m", "stop", check=True, cwd=sb.project)
        p = sb.run("browser", "http://10.10.10.5/", cwd=sb.project)
        self.assertEqual(p.returncode, 3)
        self.assertIn("halted", (p.stdout + p.stderr).lower())

    def test_vectors_are_grouped_by_status(self):
        sb = self.sb
        run = lambda *a: sb.run(*a, check=True, cwd=sb.project)
        for desc, ty in (("SQL injection in /search.php", "sqli"), ("Anonymous FTP", "ftp"), ("SMB signing off", "smb")):
            run("vector", "add", desc, "-t", ty)
        ids = {v["desc"]: v["id"] for v in sb.state()["vectors"]}
        run("vector", "working", str(ids["Anonymous FTP"]))
        run("vector", "dead", str(ids["SMB signing off"]))
        out = run("vectors").stdout
        heads = [l.strip() for l in out.splitlines() if re.match(r"^(Open|Working|Dead|Done) \d+$", l.strip())]
        self.assertEqual(heads, ["Open 1", "Working 1", "Dead 1"], out)
        self.assertLess(out.index("Open 1"), out.index("SQL injection"))
        self.assertLess(out.index("Dead 1"), out.index("SMB signing off"))
        dead = run("vectors", "--status", "dead").stdout
        self.assertIn("SMB signing off", dead)
        self.assertNotIn("Anonymous FTP", dead)
        none = run("vectors", "--status", "done")
        self.assertEqual(none.returncode, 0)
        self.assertNotIn("SQL injection", none.stdout + none.stderr)
        self.assertIn("SQL injection", run("vectors", "sqli").stdout, "the type filter stays")
        self.assertNotIn("Anonymous FTP", run("vectors", "sqli").stdout)

    def test_status_shows_the_halt_the_gates_and_what_runs(self):
        sb = self.sb
        run = lambda *a: sb.run(*a, check=True, cwd=sb.project)
        rows = lambda: [l for l in run("status").stdout.splitlines() if l.startswith("\u2502")]
        row = lambda key: next((l for l in rows() if re.match(r"\u2502\s*%s\b" % key, l)), "")
        self.assertIn("exploitation off", row("gates"))
        self.assertIn("nothing running", row("now"))
        run("gate", "vuln_scripts", "allow")
        self.assertIn("allow: vuln_scripts", row("gates"))
        running = sb.project / ".pentrail-running.json"                  # a live process on the list
        running.write_text(json.dumps({str(os.getpid()): {"cmd": "nikto -h http://10.10.10.5", "via": "pete",
                                       "since": "2026-12-17 14:02:11", "source": "shot", "label": "nikto"}}))
        now = row("now")
        for part in ("nikto", "pete", "14:02"):
            self.assertIn(part, now)
        running.unlink()
        run("panic", "-m", "lab reset")
        first = rows()[0]
        self.assertTrue(first.lstrip("\u2502 ").startswith("HALTED"), first)
        self.assertIn("lab reset", first)
        self.assertIn("panic --clear", first)
        st = sb.state()
        st["halted"] = {"at": st["halted"]["at"]}                        # an older record: no by, no reason
        (sb.project / "state.json").write_text(json.dumps(st))
        self.assertTrue(rows()[0].lstrip("\u2502 ").startswith("HALTED"))
        run("panic", "--clear")
        self.assertFalse(rows()[0].lstrip("\u2502 ").startswith("HALTED"))
        scope = sb.project / "0-scope" / "scope.md"
        scope.write_text(re.sub(r"<!-- pentrail:rules -->.*?<!-- pentrail:end rules -->", "", scope.read_text(), flags=re.S))
        self.assertIn("exploitation off", row("gates"), "no rules block: the defaults")
        self.assertNotIn("usage:", run("help", "status").stdout)

    def test_panic_sets_the_halt_before_the_vpn_goes_down(self):
        import argparse
        sb = self.sb
        pt = load_module(sb.home)
        seen = []
        pt.vpn_running = lambda: True
        def stuck_at_sudo():
            seen.append(pt.load_state(sb.project).get("halted"))
            raise KeyboardInterrupt                      # the tester gives up at the sudo prompt
        pt.vpn_down = stuck_at_sudo
        keep = {k: os.environ.get(k) for k in ("PENTRAIL_PROJECT", "PENTRAIL_ACTOR", "HOME")}
        os.environ.update(PENTRAIL_PROJECT=str(sb.project), HOME=str(sb.home))   # never a real project
        os.environ.pop("PENTRAIL_ACTOR", None)
        try:
            with self.assertRaises(KeyboardInterrupt):
                pt.cmd_panic(argparse.Namespace(clear=False, reason=["stop"]))
        finally:
            for k, v in keep.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.assertTrue(seen and seen[0], "the halt must be saved before the VPN is touched")
        self.assertTrue(sb.state()["halted"])

    def test_panic_stops_the_tool_a_shot_is_running(self):
        sb = self.sb
        pidf = sb.home / "child.pid"
        tool = sb.bin / "slowscan"
        tool.write_text(f"#!/bin/sh\necho $$ > '{pidf}'\nexec sleep 30\n")
        tool.chmod(0o755)
        def alive(pid):
            try:
                with open(f"/proc/{pid}/stat") as fh:
                    return fh.read().split(")")[-1].split()[0] != "Z"
            except OSError:
                return False
        shot = subprocess.Popen([sys.executable, str(SCRIPT), "shot", "-q", "-l", "slow", "--", "slowscan", "10.10.10.5"],
                                env=sb.env, cwd=sb.project, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        child = None
        try:
            for _ in range(100):
                if pidf.exists() and pidf.read_text().strip():
                    break
                time.sleep(0.1)
            child = int(pidf.read_text())
            time.sleep(0.5)                              # the shot has marked itself as running
            sb.run("panic", "-m", "stop", check=True, cwd=sb.project)
            shot.wait(timeout=15)
            for _ in range(50):
                if not alive(child):
                    break
                time.sleep(0.1)
            self.assertFalse(alive(child), "panic must stop the tool, not only the shot around it")
        finally:
            if shot.poll() is None:
                shot.kill()
            if child:
                with contextlib.suppress(OSError):
                    os.kill(child, 9)

    def test_graph_masks_free_text(self):
        sb = self.sb
        sb.run("cred", "add", "admin:Winter2024!", check=True, cwd=sb.project)
        sb.run("vector", "add", "creds admin:Winter2024! work on ftp", check=True, cwd=sb.project)
        sb.run("objective", "add", "log in as admin with Winter2024!", check=True, cwd=sb.project)
        out = sb.run("graph", check=True, cwd=sb.project).stdout
        self.assertNotIn("Winter2024!", out)

    def test_graph_reads_legacy_string_creds(self):
        sb = self.sb
        f = sb.project / "state.json"
        st = json.loads(f.read_text())
        st["creds"] = ["admin:Winter2024!"]
        f.write_text(json.dumps(st))
        p = sb.run("graph", cwd=sb.project)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('"Credential"', p.stdout)
        self.assertNotIn("Winter2024!", p.stdout)

    def test_graph_draws_pivots(self):
        sb = self.sb
        sb.run("scope", "add", "10.10.10.7", check=True)
        sb.run("host", "add", "10.10.10.5", check=True, cwd=sb.project)
        sb.run("host", "add", "10.10.10.7", check=True, cwd=sb.project)
        sb.run("pivot", "10.10.10.5", "10.10.10.7", check=True, cwd=sb.project)
        g = json.loads(sb.run("graph", check=True, cwd=sb.project).stdout)
        self.assertIn(("host:10.10.10.5", "host:10.10.10.7", "PIVOTS_TO"),
                      {(e["src"], e["dst"], e["kind"]) for e in g["edges"]})

    def test_hook_denies_recursive_reads_of_the_project(self):
        sb = self.sb
        for line in ("grep -r eyJ .", "rg -i password", f"grep -Rn token {sb.project}"):
            self.assertIn("credential store", json.dumps(sb.hook(line)), line)
        self.assertNotIn("credential store", json.dumps(sb.hook("grep -r open 1-enum/")))

    def test_repo_scan_of_the_project_skips_the_secret_store(self):
        sb = self.sb
        loot = sb.project / "loot"
        loot.mkdir(exist_ok=True)
        (loot / "tokens.env").write_text('XXX token="eyJhbGciOi.Zm9vYmFy.c2lnbmF0dXJlMTIz"\npassword="Hunter2Secret"\n')
        sb.run("repo", "scan", str(sb.project), "--name", "self", check=True, cwd=sb.project)
        rep = (sb.project / "repo" / "self.md").read_text()
        self.assertNotIn("loot/", rep)
        self.assertNotIn("state.json", rep)
        self.assertNotIn("Hunter2Secret", rep)

    def test_brief_names_exploitation_posture(self):
        sb = self.sb
        before = sb.run("pete", "brief", check=True, cwd=sb.project).stdout.lower()
        self.assertIn("exploitation: deny", before)        # closed by default
        sb.run("gate", "exploitation", "ask", check=True, cwd=sb.project)
        after = sb.run("pete", "brief", check=True, cwd=sb.project).stdout.lower()
        self.assertIn("exploitation: ask", after)          # the brief reflects the opened gate

    def test_attack_technique_tagging(self):
        sb = self.sb
        sb.run("shot", "-q", "--why", "service discovery", "-T", "T1046", "-T", "t1135", "-T", "bogus",
               "-l", "sv", "--", "nmap", "-sV", "10.10.10.5", check=True, cwd=sb.project)
        cmds = sb.state()["commands"]
        self.assertEqual(cmds[-1]["techniques"], ["T1046", "T1135"])   # normalised; 'bogus' dropped
        out = sb.run("techniques", check=True, cwd=sb.project).stdout
        self.assertIn("Network Service Discovery", out)
        self.assertIn("Discovery", out)                                # grouped under the tactic
        data = json.loads(sb.run("techniques", "--json", check=True, cwd=sb.project).stdout)
        self.assertEqual({d["technique"] for d in data}, {"T1046", "T1135"})
        g = json.loads(sb.run("graph", check=True, cwd=sb.project).stdout)
        self.assertIn("Technique", {n["kind"] for n in g["nodes"]})
        self.assertIn("USES_TECHNIQUE", {e["kind"] for e in g["edges"]})
        sb.run("report", check=True, cwd=sb.project)
        rpt = (sb.project / "5-report" / "report.md").read_text()
        self.assertIn("ATT&CK techniques", rpt)
        self.assertIn("T1046", rpt)
        # the guardrail still extracts the real command past -T (the inner cmd is scope-checked)
        self.assertEqual(sb.hook("pentrail shot -q --by pete -T T1046 -l x -- nmap -sV 10.10.10.5"), {})

    def test_objectives_record_and_outcome(self):
        sb = self.sb
        sb.run("host", "add", "10.10.10.5", check=True, cwd=sb.project)      # so the graph has the node to TARGET
        sb.run("objective", "add", "read the backups dump", "-t", "10.10.10.5", check=True, cwd=sb.project)
        sb.run("objective", "add", "get a foothold", check=True, cwd=sb.project)
        sb.run("objective", "blocked", "O2", "needs valid creds", check=True, cwd=sb.project)  # O-prefix id
        sb.run("objective", "1", "met", "F02", check=True, cwd=sb.project)                      # 'id verb' order
        objs = {o["id"]: o for o in sb.state()["objectives"]}
        self.assertEqual(objs[1]["status"], "met")
        self.assertEqual(objs[1]["evidence"], "F02")
        self.assertEqual(objs[2]["status"], "blocked")
        self.assertEqual(objs[2]["blocker"], "needs valid creds")
        out = sb.run("objectives", check=True, cwd=sb.project).stdout
        self.assertIn("read the backups dump", out)
        self.assertIn("1 still open", out)                       # O2 (blocked) counts as still open
        # objectives head the report and become Objective nodes in the graph
        sb.run("report", check=True, cwd=sb.project)
        self.assertIn("read the backups dump", (sb.project / "5-report" / "report.md").read_text())
        g = json.loads(sb.run("graph", check=True, cwd=sb.project).stdout)
        self.assertIn("Objective", {n["kind"] for n in g["nodes"]})
        self.assertIn("TARGETS", {e["kind"] for e in g["edges"]})
        sb.run("objective", "rm", "1", check=True, cwd=sb.project)
        self.assertEqual([o["id"] for o in sb.state()["objectives"]], [2])

    def test_step_add_list_rm_and_actor_cannot(self):
        sb = self.sb
        p = sb.run("step", "add", "smb", "enum4linux-ng -A {t}", "--why", "users and shares",
                   check=True, cwd=sb.project)
        self.assertIn("S1 on smb", p.stdout)
        self.assertEqual([(s["on"], s["cmd"], s["why"]) for s in sb.state()["steps"]],
                         [("smb", "enum4linux-ng -A {t}", "users and shares")])
        self.assertIn("S1", sb.run("step", cwd=sb.project).stdout)
        self.assertNotEqual(sb.run("step", "add", "http", "curl example.com", cwd=sb.project).returncode, 0,
                            "a step must carry the host ({t}/{url}/{name})")
        act = sb.run("step", "add", "smb", "id {t}", env={"PENTRAIL_ACTOR": "pete"}, cwd=sb.project)
        self.assertEqual(act.returncode, 3, "an actor cannot change the tester's steps")
        sb.run("step", "rm", "S1", check=True, cwd=sb.project)
        self.assertEqual(sb.state()["steps"], [])

    def test_runs_splits_a_round_number_used_again(self):
        sb = self.sb
        st = sb.state()
        for i, why in enumerate(("round 1: ports", "round 1: versions", "round 2: web", "round 1: smb")):
            st["commands"].append({"id": 40 + i, "cmd": f"nmap -p{i} 10.10.10.5", "prog": "nmap", "rc": 0,
                                   "ts": f"2030-01-0{i + 1} 10:00:00", "phase": "enum", "hosts": ["10.10.10.5"],
                                   "file": f"1-enum/evidence/s{i}.txt", "via": "pete", "why": why})
        (sb.project / "state.json").write_text(json.dumps(st))
        lines = [l for l in sb.run("runs", check=True, cwd=sb.project).stdout.splitlines() if "PeTe round" in l]
        self.assertEqual(len(lines), 3, "\n".join(lines))            # a new session's 'round 1' is a new round
        self.assertIn("#43", lines[0])
        self.assertIn("#40-#41", lines[2])

    def test_runs_lists_rounds_and_captures(self):
        sb = self.sb
        run = lambda *a, **k: sb.run(*a, check=True, cwd=sb.project, **k)
        run("shot", "-q", "--", "nmap", "-sV", "10.10.10.5")
        run("round", "10.10.10.5", "--go")                              # a round of yours, recorded in state
        mine = sb.state()["rounds"][0]["ids"]
        self.assertTrue(mine, "the round ran at least one step")
        run("cred", "add", "svc:Winter2024!")
        pete = {"PENTRAIL_ACTOR": "pete"}
        run("shot", "-q", "--why", "round 1: versions again", "--", "nmap", "-sV", "-p22", "10.10.10.5", env=pete)
        run("shot", "-q", "--why", "round 1: shares as svc with Winter2024!", "--",
            "netexec", "smb", "10.10.10.5", "-u", "svc", "-p", "Winter2024!", env=pete)
        st = sb.state()
        a, b = [c["id"] for c in st["commands"][-2:]]
        st["rounds"].append({"n": 2, "host": "10.10.10.5", "ts": "2030-01-01 09:00:00", "by": "", "ids": [],
                             "stopped": True, "steps": [{"n": 1, "title": "UDP", "line": "sudo nmap -sU 10.10.10.5",
                                                         "kind": "ask", "outcome": "not reached"}]})
        nid = max(c["id"] for c in st["commands"]) + 1
        for i, cmd in enumerate(("curl -s http://10.10.10.5/", "feroxbuster -u http://10.10.10.5")):
            st["commands"].append({"id": nid + i, "cmd": cmd, "prog": cmd.split()[0], "ts": f"2030-01-01 10:0{i}:00",
                                   "rc": 0, "phase": "enum", "file": "1-enum/evidence/box1_web.log",
                                   "hosts": ["10.10.10.5"], "via": ""})
        (sb.project / "state.json").write_text(json.dumps(st))
        out = run("runs").stdout
        lines = out.splitlines()
        at = lambda text: next(i for i, l in enumerate(lines) if text in l)
        capture, stopped, theirs = at("capture"), at("round 2"), at("PeTe round 1")
        yours = next(i for i, l in enumerate(lines) if "round 1" in l and "PeTe" not in l)
        self.assertLess(capture, stopped, out)                          # newest first
        self.assertLess(stopped, theirs, out)
        self.assertLess(theirs, yours, out)
        self.assertIn(f"#{nid}-#{nid + 1}", lines[capture])
        self.assertIn(f"#{a}-#{b}", lines[theirs])
        self.assertIn("you", lines[yours])
        self.assertIn(f"#{mine[0]}", lines[yours])
        self.assertIn("stopped", lines[stopped])
        self.assertIn("no command ran", lines[stopped])
        self.assertIn("pentrail runbook --ids", out)
        verbose = run("runs", "-v").stdout
        self.assertIn("not reached", verbose)                           # a round of yours: its steps
        self.assertIn("ran", verbose)
        self.assertIn("netexec smb", verbose)                           # an assistant's round: its commands
        self.assertIn("why: shares as svc with", verbose)                # and why it ran them
        self.assertNotIn("Winter2024!", out + verbose, "no credential in what an assistant may read")
        self.assertEqual(run("runs", env=pete).returncode, 0, "PeTe may read it")

    def test_round_blocks_actor_and_needs_go(self):
        sb = self.sb
        p = sb.run("round", "10.10.10.5", cwd=sb.project)      # no --go, not a terminal
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("--go", p.stdout)
        self.assertEqual(sb.state().get("commands", []), [], "nothing runs without --go")
        a = sb.run("round", "10.10.10.5", "--go", env={"PENTRAIL_ACTOR": "pete"}, cwd=sb.project)
        self.assertEqual(a.returncode, 3)
        self.assertIn("BLOCKED", a.stdout + a.stderr)

    def test_shot_records_why_and_trace_filters_by_actor(self):
        sb = self.sb
        p = sb.run("shot", "-q", "--why", "versions on 22 and 80", "-l", "sv", "--", "nmap", "-sV", "10.10.10.5",
                   env={"PENTRAIL_ACTOR": "pete"}, cwd=sb.project)
        self.assertEqual(p.returncode, 0, p.stderr)
        sb.run("shot", "-q", "-l", "mine", "--", "nmap", "-p22", "10.10.10.5", check=True, cwd=sb.project)
        cmds = sb.state()["commands"]
        self.assertEqual([(c["via"], c.get("why", "")) for c in cmds],
                         [("pete", "versions on 22 and 80"), ("", "")])
        t = json.loads(sb.run("trace", "--by", "pete", "--json", check=True).stdout)
        got = [c for h in t["hosts"] for c in h["commands"]]
        self.assertEqual([(c["by"], c["why"]) for c in got], [("pete", "versions on 22 and 80")])
        t = json.loads(sb.run("trace", "--by", "you", "--json", check=True).stdout)
        self.assertEqual([c["by"] for h in t["hosts"] for c in h["commands"]], ["you"])
        self.assertIn("why: versions on 22 and 80", (sb.project / "logbook.md").read_text())

    def test_mitm_and_cracking_rules(self):
        sb = self.sb
        # add stand-in attack tools so a shot would have something to run
        for name in ("responder", "hashcat"):
            f = sb.bin / name
            f.write_text(f"#!/bin/sh\necho {name} >> '{sb.marker}'\n")
            f.chmod(0o755)
        # mitm: denied by default for an actor, and the tool never runs
        p = sb.run("shot", "-q", "-l", "r", "--", "responder", "-I", "eth0",
                   env={"PENTRAIL_ACTOR": "pete"}, cwd=sb.project)
        self.assertEqual(p.returncode, 3)
        self.assertIn("PeTe rule mitm: deny", (sb.project / "logbook.md").read_text())
        self.assertFalse(sb.marker.exists(), "a denied attack tool must not run")
        # cracking: denied, and the hook tells PeTe to surface the hash instead
        hook = sb.hook("pentrail shot -q --by pete -l c -- hashcat -m 1000 hash.txt rockyou.txt")
        out = json.dumps(hook)
        self.assertIn("cracking", out)
        self.assertIn("surface the hash", out)
        # the tester can turn mitm on in scope.md; then the hook no longer denies it
        scope = sb.project / "0-scope" / "scope.md"
        scope.write_text(scope.read_text()
                         + "\n<!-- pentrail:rules -->\n- mitm: allow\n<!-- pentrail:end rules -->\n")
        hook = sb.hook("pentrail shot -q --by pete -l r -- responder -I eth0")
        self.assertNotIn("mitm: deny", json.dumps(hook))

    def test_pete_rules_deny_inside_shot_for_an_actor(self):
        sb = self.sb
        p = sb.run("shot", "-q", "-l", "h", "--", "hydra", "-l", "root", "-P", "x.txt", "ssh://10.10.10.5",
                   env={"PENTRAIL_ACTOR": "pete"}, cwd=sb.project)
        self.assertEqual(p.returncode, 3)
        self.assertFalse(sb.marker.exists(), "a denied tool must not run")
        self.assertIn("PeTe rule brute_force: deny", (sb.project / "logbook.md").read_text())
        p = sb.run("shot", "-q", "-l", "h", "--", "hydra", "-l", "root", "-P", "x.txt", "ssh://10.10.10.5",
                   cwd=sb.project)
        self.assertEqual(p.returncode, 0, "the PeTe rules are for an assistant, not for you")

    def test_runbook(self):
        sb = self.sb
        sb.run("shot", "-q", "--why", "first look", "-l", "a", "--", "nmap", "-sV", "10.10.10.5",
               env={"PENTRAIL_ACTOR": "pete"}, check=True, cwd=sb.project)
        sb.run("shot", "-q", "-l", "nxc", "--", "netexec", "smb", "10.10.10.5", "-u", "admin", "-p", "Secret123",
               check=True, cwd=sb.project)
        sb.run("shot", "-q", "-l", "pipe", "--", "sh", "-c", "nmap -p80 10.10.10.5 | head -3",
               check=True, cwd=sb.project)
        text = sb.run("runbook", "-H", "10.10.10.5", check=True).stdout
        self.assertIn("--why 'rerun of #1: first look' -- nmap -sV 10.10.10.5", text)
        self.assertNotIn("Secret123", text)
        self.assertRegex(text, r"(?m)^# pentrail shot .*netexec .*-p \[secret\]$", "a step with a secret is commented out")
        self.assertIn("-- sh -c 'nmap -p80 10.10.10.5 | head -3'", text, "a shell line is kept quoted, not wrapped twice")
        self.assertIn("by pete", text)
        only = sb.run("runbook", "--by", "pete", check=True).stdout
        self.assertEqual(only.count("pentrail shot -q"), 1)
        out = sb.project / "rerun.sh"
        sb.run("runbook", "--ids", "1", "-o", str(out), check=True)
        time.sleep(1.1)                 # the same command in the same second counts as the same record
        p = subprocess.run(["sh", str(out)], env=sb.env, capture_output=True, text=True, timeout=60,
                           stdin=subprocess.DEVNULL)
        self.assertEqual(p.returncode, 0, p.stderr)
        last = sb.state()["commands"][-1]
        self.assertEqual((last["cmd"], last["why"]), ("nmap -sV 10.10.10.5", "rerun of #1: first look"))

    def test_enum_doc_holds_what_was_found_not_a_todo_list(self):
        sb = self.sb
        sb.run("shot", "-q", "-l", "sv", "--", "nmap", "-sV", "10.10.10.5", check=True, cwd=sb.project)
        doc = sb.project / "1-enum" / "enum.md"
        text = doc.read_text()
        self.assertIn("| 22/tcp | ssh | OpenSSH 8.2 |", text)
        self.assertNotIn("Checklist", text)
        self.assertNotIn("- [ ]", text)
        # a doc from before 1.10.0 loses its checklist section and keeps the rest
        old = text.replace("### Logged notes", "### Checklist\n<!-- pentrail:auto checklist 10.10.10.5 -->\n"
                           "- [ ] 22/ssh: ssh-audit 10.10.10.5\n<!-- pentrail:end checklist 10.10.10.5 -->\n\n"
                           "### Logged notes", 1).replace("## Notes\n", "## Notes\nmine\n", 1)
        doc.write_text(old)
        sb.run("shot", "-q", "-l", "p22", "--", "nmap", "-p22", "10.10.10.5", check=True, cwd=sb.project)
        text = doc.read_text()
        self.assertNotIn("Checklist", text)
        self.assertIn("## Notes\nmine\n", text)
        steps = sb.run("next", "--steps", check=True, cwd=sb.project).stdout
        self.assertIn("ssh-audit 10.10.10.5", steps, "the standard steps stay in 'pentrail next --steps'")
        self.assertRegex(steps, r"done  Service versions \(-sV\) on every open TCP port  #1",
                         "a done step names the command that did it")

    def test_next_shows_what_ran_per_port_not_advice(self):
        sb = self.sb
        sb.run("shot", "-q", "-l", "sv", "--", "nmap", "-sV", "10.10.10.5", check=True, cwd=sb.project)
        sb.run("shot", "-q", "-l", "p22", "--", "nmap", "-p22", "--script", "ssh-auth-methods", "10.10.10.5",
               check=True, cwd=sb.project)
        sb.run("shot", "-q", "--why", "default creds page", "-l", "web", "--", "netexec", "http://10.10.10.5:80/",
               env={"PENTRAIL_ACTOR": "pete"}, check=True, cwd=sb.project)
        out = sb.run("next", check=True, cwd=sb.project).stdout
        blocks = {b.split()[0]: b for b in out.split("\n\n") if b.strip()}
        self.assertIn("#1", blocks["Scans"])
        self.assertIn("not yet: all TCP ports (-p-), UDP, virtual hosts", blocks["Scans"])
        self.assertIn("#2", blocks["22/tcp"])
        self.assertNotIn("#1", blocks["22/tcp"], "a scan of every port is under Scans, not per port")
        self.assertRegex(blocks["80/tcp"], r"#3 .*netexec http://10.10.10.5:80/  by pete: default creds page")
        for advice in ("ssh-audit", "feroxbuster", "nikto", "Next"):
            self.assertNotIn(advice, out, "next shows what ran, not what pentrail would run")
        self.assertIn("ssh-audit", sb.run("suggest", check=True, cwd=sb.project).stdout)

    def test_report_draws_the_attack_path_and_web_figures(self):
        import xml.etree.ElementTree as ET
        sb = self.sb
        figs = sb.project / "5-report" / "figures"
        run = lambda *a: sb.run(*a, check=True, cwd=sb.project)
        run("shot", "-q", "--", "nmap", "-sV", "10.10.10.5")
        run("report")
        self.assertFalse(figs.exists(), "nothing beyond ports and versions: no figures yet")
        run("shot", "-q", "--", "feroxbuster", "-u", "http://10.10.10.5")
        run("vector", "add", "SQL injection in http://10.10.10.5/search.php", "-t", "sqli")
        vid = max(v["id"] for v in sb.state()["vectors"])
        run("finding", str(vid), "-s", "High")                              # F01, found in enum
        run("flag", "user", "3c1e9a7f2b8d4e6f0a1b2c3d4e5f6a7b")
        run("phase", "privesc")
        run("finding", "Sudo <script>alert(1)</script> & vim", "-s", "High")  # F02, a title with markup
        run("flag", "root", "9f8e7d6c5b4a39281706f5e4d3c2b1a0")
        run("cred", "add", "svc:Winter2024!")
        run("pivot", "10.10.10.5", "10.10.10.7", "--via", "ssh as svc with Winter2024!")
        run("report", "--html")
        names = sorted(f.name for f in figs.iterdir())
        self.assertEqual(names, ["attack-path.svg", "severity.svg", "web-http-10.10.10.5.svg"])
        for f in figs.iterdir():
            ET.fromstring(f.read_text())                                     # well-formed: text is escaped
            self.assertNotIn("3c1e9a7f", f.read_text(), "a flag's value is never drawn")
        ap = (figs / "attack-path.svg").read_text()
        self.assertNotIn("<script>", ap)
        self.assertIn("&lt;script&gt;", ap)
        self.assertIn("Winter2024!", ap, "like the report, the figures show credentials unless --mask")
        self.assertIn(">F01</text>", (figs / "web-http-10.10.10.5.svg").read_text(), "F01 marks /search.php")
        pt = load_module(sb.home)
        st = json.loads((sb.project / "state.json").read_text())
        rows, pivots, _ = pt.attack_path(sb.project, st, pt.list_findings(sb.project))
        cells = {r["host"]: [[c[2] for c in cell] for cell in r["cells"]] for r in rows}
        self.assertEqual([r["host"] for r in rows], ["10.10.10.5", "10.10.10.7"])
        first = cells["10.10.10.5"]
        self.assertTrue(first[0] and first[0][0].startswith("22 ssh"), first)
        self.assertEqual([t.split()[0] for t in first[1]], ["F01", "user"], "found in enum: initial access")
        self.assertEqual([t.split()[0] for t in first[2]], ["F02", "root"], "found in privesc: privilege escalation")
        self.assertEqual(first[3], ["to 10.10.10.7: ssh as svc with Winter2024!"])
        self.assertEqual(cells["10.10.10.7"][1], ["from 10.10.10.5: ssh as svc with Winter2024!"])
        self.assertEqual(pivots, [("10.10.10.5", "10.10.10.7")])
        md = (sb.project / "5-report" / "report.md").read_text()
        for name in names:
            self.assertIn(f"](figures/{name})", md)
        html = (sb.project / "5-report" / "report.html").read_text()
        self.assertEqual(html.count('<figure class="fig"><svg'), 3, "the HTML is one file: figures inline")
        self.assertNotIn('src="figures/', html)
        run("report", "--mask")
        self.assertNotIn("Winter2024!", (figs / "attack-path.svg").read_text())


    def test_report_html_is_offline_in_the_studio_style(self):
        sb = self.sb
        run = lambda *a: sb.run(*a, check=True, cwd=sb.project)
        for sev in ("Critical", "High", "Medium", "Low", "Info"):
            run("finding", f"{sev} example", "-s", sev)
        run("report", "--html")
        html = (sb.project / "5-report" / "report.html").read_text()
        style = "".join(re.findall(r"<style[^>]*>(.*?)</style>", html, re.S))
        self.assertNotIn("://", style + "".join(re.findall(r"<link[^>]*>", html)),
                         "the report needs no network: no web fonts, no remote CSS")
        self.assertIn("-apple-system", style, "GitHub's system font stack")
        self.assertIn("#cf222e", style, "the studio's red accent")
        self.assertNotIn("#10151f", style, "code blocks are light, as on GitHub")
        labels = {"critical": "#d1242f", "high": "#bc4c00", "medium": "#9a6700", "low": "#424a53", "info": "#59636e"}
        for sev, colour in labels.items():                     # the labels use the studio's scale
            self.assertRegex(style, rf"\.sev-{sev}\s*\{{[^}}]*{colour}")
        want = {"Critical": "#d1242f", "High": "#bc4c00", "Medium": "#9a6700", "Low": "#59636e", "Info": "#8c959f"}
        self.assertEqual(load_module(sb.home).SEV_COLOUR, want)
        bars = (sb.project / "5-report" / "figures" / "severity.svg").read_text()
        for colour in want.values():
            self.assertIn(f'fill="{colour}"', bars)
    def test_shot_draws_the_terminal_and_redraw_marks_it_later(self):
        sb = self.sb
        ev = sb.project / "1-enum" / "evidence"
        p = sb.run("shot", "-q", "--why", "versions", "--mark", "OpenSSH", "-l", "sv", "--", "nmap", "-sV",
                   "10.10.10.5", env={"PENTRAIL_ACTOR": "pete"}, cwd=sb.project)
        self.assertEqual(p.returncode, 0, p.stderr)
        svg, txt = next(ev.glob("*_sv.svg")), next(ev.glob("*_sv.txt"))
        text = svg.read_text()
        for part in ("by pete", "why: versions", sb.pt_red_tint):
            self.assertIn(part, text)
        c = sb.state()["commands"][-1]
        self.assertTrue(c["file"].endswith((".png", ".svg")), c["file"])
        self.assertIn("OpenSSH", sb.run("show", str(c["id"]), check=True, cwd=sb.project).stdout)
        before = txt.read_bytes()
        sb.run("shot", "--redraw", str(c["id"]), "--dim", "Nmap", check=True, cwd=sb.project)
        self.assertNotIn(sb.pt_red_tint, svg.read_text(), "redrawn with the new marks only")
        self.assertEqual(txt.read_bytes(), before, "the text evidence is never touched")
        self.assertIn(f"redrew #{c['id']}", (sb.project / "logbook.md").read_text())
        self.assertNotEqual(sb.run("shot", "--mark", "([", "--", "nmap", "10.10.10.5", cwd=sb.project).returncode, 0)

    def test_browser_keeps_tokens_and_blocks_what_is_out_of_scope(self):
        import base64 as b64
        sb = self.sb
        pt = load_module(sb.home)
        st = json.loads((sb.project / "state.json").read_text())
        sent = []
        tok = make_jwt({"email": "alice@corp.test", "role": "admin", "exp": 9999999999, "iat": 1},
                       {"alg": "HS256", "kid": "k1"})
        stored = make_jwt({"sub": "svc", "exp": 9999999999, "iat": 1}, {"alg": "RS256"})
        png = b"\x89PNG\r\n\x1a\nfake"
        def call(method, params):
            if method == "script.evaluate":
                return {"result": {"type": "string", "value": json.dumps({"localStorage auth": json.dumps({"t": stored})})}}
            return {"data": b64.b64encode(png).decode()}
        run = pt.BrowserRun(sb.project, pt.Scope(sb.project, st), allow=["sso.corp.test"], mode="strict",
                            send=lambda m, p: sent.append((m, p["request"])), call=call, log=lambda line: None)
        def req(rid, url, headers=(), cookies=()):
            return {"type": "event", "method": "network.beforeRequestSent", "params": {"isBlocked": True, "request": {
                "request": rid, "url": url, "method": "GET", "headers": [{"name": k, "value": {"type": "string", "value": v}}
                                                                         for k, v in headers],
                "cookies": [{"name": k, "value": {"type": "string", "value": v}} for k, v in cookies]}}}
        run.on_event(req("r1", "http://10.10.10.5/api/me", [("Authorization", "Bearer " + tok)], [("PHPSESSID", "s3ss10nvalue42")]))
        run.on_event(req("r2", "https://tracker.example/x.js"))
        run.on_event(req("r3", "https://sso.corp.test/login"))
        run.on_event({"type": "event", "method": "network.responseCompleted", "params": {
            "request": {"request": "r1"}, "response": {"status": 200, "headers": []}}})
        run.on_event({"type": "event", "method": "browsingContext.load", "params": {"context": "c1", "url": "http://10.10.10.5/"}})
        run.run_jobs(force=True)
        self.assertEqual(sent, [("network.continueRequest", "r1"), ("network.failRequest", "r2"),
                                ("network.continueRequest", "r3")], "in scope and --allow go on, the rest is blocked")
        self.assertEqual(sorted(t["kind"] for t in run.tokens.values()), ["cookie", "jwt", "jwt"])
        ev = pt.evidence_dir(sb.project, "enum")
        args = type("A", (), {"allow": ["sso.corp.test"]})()
        with contextlib.redirect_stdout(io.StringIO()):
            pt.browser_save(sb.project, run, "http://10.10.10.5/", ev, "box1_x_browser-10.10.10.5", pt.datetime.now(),
                            "pete", "log in as alice", args)
        st = sb.state()
        c = st["commands"][-1]
        self.assertEqual((c["cmd"], c["via"], pt.cmd_source(c)), ("browser http://10.10.10.5/", "pete", "browser"))
        self.assertTrue((sb.project / c["shot"]).is_file())
        creds = {(x["kind"], x["user"]) for x in st["creds"]}
        self.assertTrue({("jwt", "alice@corp.test"), ("jwt", "svc"), ("cookie", "")} <= creds, creds)
        self.assertIn("http://10.10.10.5/api/me", [w["url"] for w in st["web"]])
        leads = " | ".join(v["desc"] for v in st["vectors"] if v.get("type") == "jwt")
        self.assertIn("HS256", leads)
        self.assertNotIn("alg 'none'", leads, "the session cookie is no JWT")
        env = sb.project / "loot" / "tokens.env"
        self.assertEqual(env.stat().st_mode & 0o777, 0o600)
        self.assertIn("export JWT=", env.read_text())
        log = (sb.project / "logbook.md").read_text()
        self.assertIn("1 request(s) blocked", log)
        self.assertNotIn(tok, log + (sb.project / c["file"]).read_text(), "no token in the logbook or the session log")
        # a shot uses the newest JWT without showing it; the record keeps the placeholder
        p = sb.run("shot", "-q", "--", "probe", "-H", "Authorization: Bearer {{jwt}}", "http://10.10.10.5/api/me",
                   cwd=sb.project)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(f"Authorization: Bearer {stored}", (sb.home / "probe.txt").read_text())
        last = sb.state()["commands"][-1]["cmd"]
        self.assertIn("{{jwt}}", last)
        self.assertNotIn(stored, last + (sb.project / "logbook.md").read_text())
        sb.run("shot", "-q", "--", "probe", "-H", "X: {{bearer}}", "http://10.10.10.5/", check=True, cwd=sb.project)
        self.assertIn(stored, (sb.home / "probe.txt").read_text(), "a JWT is a bearer token too")
        p = sb.run("shot", "-q", "--", "probe", "-H", "X: {{bearer:10.10.10.99}}", "http://10.10.10.5/", cwd=sb.project)
        self.assertEqual(p.returncode, 2)
        self.assertIn("No bearer for 10.10.10.99", p.stderr + p.stdout)
        # the guardrail: a window is the tester's yes, a headless look is allowed, a token is credential use
        sb.run("pete", "install", check=True, cwd=sb.project)
        self.assertEqual(sb.hook("pentrail browser http://10.10.10.5/")["hookSpecificOutput"]["permissionDecision"], "ask")
        self.assertEqual(sb.hook("pentrail browser --headless --for 10 http://10.10.10.5/"), {})
        decision = sb.hook("pentrail shot -q --by pete -- curl -H 'Authorization: Bearer {{jwt}}' http://10.10.10.5/")
        self.assertEqual(decision["hookSpecificOutput"]["permissionDecision"], "ask")
        p = sb.run("browser", "http://8.8.8.8/", "--headless", env={"PENTRAIL_ACTOR": "pete"}, cwd=sb.project)
        self.assertEqual(p.returncode, 3, "the start page must be in scope")

    def test_review_fixes_for_pete_and_the_record(self):
        sb = self.sb
        pete = {"PENTRAIL_ACTOR": "pete"}
        (sb.project / "loot").mkdir(exist_ok=True)
        (sb.project / "loot" / "tokens.env").write_text("export JWT=eyJsecret\n")
        # an actor never widens the browser's reach, and never reads the credential store, not even in a shot
        for args in (["browser", "--headless", "--allow", "evil.example", "http://10.10.10.5/"],
                     ["browser", "--headless", "--proxy", "1.2.3.4:8080", "http://10.10.10.5/"],
                     ["shot", "-q", "--", "cat", "loot/tokens.env"],
                     ["shot", "-q", "--", "cat", "lo?t/tok*"],
                     ["shot", "-q", "--", "cat", "../box1/state.json"]):
            self.assertEqual(sb.run(*args, env=pete, cwd=sb.project).returncode, 3, args)
        sb.run("pete", "install", check=True, cwd=sb.project)
        for cmd in ("pentrail browser --headless --allow evil.example http://10.10.10.5/",
                    "pentrail shot -q --by pete --why x -- cat loot/tokens.env", "cat lo?t/*", "cat sta*.json"):
            self.assertEqual(sb.hook(cmd)["hookSpecificOutput"]["permissionDecision"], "deny", cmd)
        why = sb.hook("curl -s http://10.10.10.5/loot/index.html")["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertNotIn("credential", why, "a URL's path is no file of yours (it is denied for going around shot)")
        # a token the tool prints back gets its placeholder again
        sb.run("cred", "add", "svc:Winter2024!", check=True, cwd=sb.project)
        st = json.loads((sb.project / "state.json").read_text())
        pt = load_module(sb.home)
        with pt.locked(sb.project):
            st = pt.load_state(sb.project)
            pt.add_cred(st, pt.cred_entry("alice", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2ln", "10.10.10.5", kind="jwt"))
            pt.save_state(sb.project, st)
        p = sb.run("shot", "-l", "echo", "--", "say", "-H", "Authorization: Bearer {{jwt}}", "http://10.10.10.5/",
                   check=True, cwd=sb.project)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", p.stdout, "nor on the screen")
        self.assertIn("> -H Authorization: Bearer {{jwt}}", p.stdout)
        ev = next((sb.project / "1-enum" / "evidence").glob("*_echo.txt")).read_text()
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", ev)
        self.assertIn("{{jwt}}", ev)
        # --redraw draws evidence only, and a picture in scans/ is never read as a scan
        (sb.project / "1-enum" / "scans" / "initial.txt").write_text(
            "# Nmap 7.94 scan initiated x as: nmap -oN initial.txt 10.10.10.5\nNmap scan report for 10.10.10.5\n22/tcp open ssh\n")
        sb.run("next", check=True, cwd=sb.project)
        cid = next(c["id"] for c in sb.state()["commands"] if "initial.txt" in c.get("file", ""))
        self.assertNotEqual(sb.run("shot", "--redraw", str(cid), "--mark", "ssh", cwd=sb.project).returncode, 0)
        self.assertFalse((sb.project / "1-enum" / "scans" / "initial.svg").exists())
        # a masked HTML report carries no credential in a screenshot
        sb.run("shot", "-q", "-l", "pw", "--", "probe", "Winter2024!", "http://10.10.10.5/", check=True, cwd=sb.project)
        vid = None
        with pt.locked(sb.project):
            st = pt.load_state(sb.project)
            c = st["commands"][-1]
            vid = pt.add_vector(sb.project, st, "password in output", "10.10.10.5", by=c["id"])
            pt.save_state(sb.project, st)
        sb.run("finding", str(vid), check=True, cwd=sb.project)
        sb.run("report", "--mask", "--html", check=True, cwd=sb.project)
        html = (sb.project / "5-report" / "report.html").read_text()
        self.assertNotIn("Winter2024!", html)
        self.assertIn("[hidden]", html)

    def test_a_scan_file_cannot_name_its_own_command(self):
        sb = self.sb
        scans = sb.project / "1-enum" / "scans"
        (scans / "page.html").write_text("<html>\n# Nmap 7.94 scan initiated Mon Jan  1 00:00:00 2024 as: "
                                         "nmap -oN /home/x/.bashrc 10.10.10.5\n22/tcp open ssh\n")
        (scans / "real.nmap").write_text("# Nmap 7.94 scan initiated Mon Jan  1 00:00:00 2024 as: nmap -p22 -oN "
                                         "real.nmap 10.10.10.5\nNmap scan report for 10.10.10.5\n22/tcp open ssh\n")
        sb.run("next", check=True, cwd=sb.project)                 # reads 1-enum/scans/
        cmds = sorted(c["cmd"] for c in sb.state()["commands"])
        self.assertEqual(cmds, ["(file) 1-enum/scans/page.html", "nmap -p22 -oN real.nmap 10.10.10.5"])
        text = sb.run("runbook", check=True).stdout
        self.assertIn("# pentrail shot -q -l rerun-", text)
        self.assertNotRegex(text, r"(?m)^pentrail shot", "a command line read from a file is never run blind")

    def test_hostfile(self):
        sb = self.sb
        sb.run("hostfile", "add", "box1.htb", "www.box1.htb", check=True, cwd=sb.project)
        sb.hosts.write_text(sb.hosts.read_text() + "10.10.10.4\tdc01.htb old.htb\n")
        p = sb.run("hostfile", "add", "10.10.10.5", "dc01.htb", stdin="y\n", check=True)
        self.assertIn("scope: in scope", p.stdout)
        lines = sb.hosts.read_text().splitlines()
        self.assertIn("10.10.10.4\told.htb", lines, "your line keeps its other names")
        self.assertIn("10.10.10.5\tdc01.htb\t# pentrail:box1", lines)
        sb.run("hostfile", "rm", "www.box1.htb", check=True)
        self.assertNotIn("www.box1.htb", sb.hosts.read_text())
        sb.run("hostfile", "clean", check=True)
        self.assertEqual(sb.hosts.read_text(), "127.0.0.1\tlocalhost\n10.10.10.4\told.htb\n")

    def test_pete_install_status_remove(self):
        sb = self.sb
        own = {"permissions": {"allow": ["Bash(ls *)"]}, "model": "mine"}
        (sb.project / ".claude").mkdir()
        (sb.project / ".claude" / "settings.json").write_text(json.dumps(own))
        p = sb.run("pete", "install", check=True)
        self.assertIn("wrote 14 skills", p.stdout)
        self.assertEqual(sb.run("pete", "install", check=True).stdout.count("nothing to change"), 1)
        s = json.loads((sb.project / ".claude" / "settings.json").read_text())
        self.assertEqual(s["model"], "mine")
        self.assertIn("Bash(ls *)", s["permissions"]["allow"])
        self.assertEqual(s["env"]["PENTRAIL_PROJECT"], str(sb.project))
        stamp = json.loads((sb.project / ".claude" / "pentrail-ai.json").read_text())
        self.assertEqual(stamp["version"], (AI / "VERSION").read_text().strip())
        self.assertEqual(sb.run("pete", "status").returncode, 0, sb.run("pete", "status").stdout)
        self.assertIn("pentrail trace --by pete", sb.run("pete").stdout)
        sb.run("pete", "remove", check=True)
        self.assertFalse((sb.project / "CLAUDE.md").exists())
        self.assertEqual(json.loads((sb.project / ".claude" / "settings.json").read_text()), own)

    def test_guardrail_hook(self):
        sb = self.sb
        sb.run("pete", "install", check=True)
        d = sb.hook("nmap -sV 10.10.10.5")["hookSpecificOutput"]
        self.assertEqual(d["permissionDecision"], "deny")
        self.assertIn("pentrail shot -q --by pete --why", d["permissionDecisionReason"])
        self.assertEqual(sb.hook("curl http://8.8.8.8/")["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(sb.hook("pentrail shot -q --by pete --why 'x y' -l a -- nmap 10.10.10.5"), {})
        self.assertEqual(sb.hook("pentrail pete install")["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(sb.hook("pentrail shot -q --by pete --why 'x' -l h -- hydra -P x ssh://10.10.10.5")
                         ["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(sb.hook("pentrail trace --by pete"), {})
        self.assertEqual(sb.hook("pentrail runs -v"), {}, "PeTe reads its rounds like the trace")
        for read in ("cat state.json", "cat loot/tokens.env", "grep -r eyJ loot", "ls .browser/profile-1/",
                     "python3 -c 'print(open(\"state.json\").read())'"):
            d = sb.hook(read)["hookSpecificOutput"]
            self.assertEqual(d["permissionDecision"], "deny", read)
            self.assertIn("{{jwt}}", d["permissionDecisionReason"])
        self.assertEqual(sb.hook("cat 1-enum/enum.md"), {}, "the docs stay readable")


class TestCapture(unittest.TestCase):
    """A capture typed into a real terminal: what you run is in state.json before you exit."""

    def drive(self, shell, zshenv=None):
        sb = Sandbox()
        self.addCleanup(sb.close)
        env = dict(sb.env, SHELL=shell)
        # Debian and Ubuntu run compinit from /etc/zsh/zshrc; on a machine with a completion
        # directory it calls insecure (CI runners) it first asks y/n, and would take the
        # first letter typed below as the answer. That is the machine's setup, not pentrail's.
        (sb.home / ".zshenv").write_text("skip_global_compinit=1\n" + (zshenv or ""))
        (sb.home / ".zshrc").write_text("PS1='pt-ready%# '\n")
        (sb.home / ".bashrc").write_text("PS1='pt-ready\\$ '\n")
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(sb.project)
            os.execve(sys.executable, [sys.executable, str(SCRIPT), "capture", "t1"], env)
        buf = []
        def pump(seconds):
            end = time.time() + seconds
            while time.time() < end:
                if select.select([fd], [], [], 0.1)[0]:
                    try:
                        buf.append(os.read(fd, 65536))
                    except OSError:
                        return
        def ports():
            st = sb.state()
            return sorted(p["port"] for h in st["hosts"] for p in h["ports"])
        def screen():
            return b"".join(buf).decode("utf-8", "replace")[-1200:]
        try:
            for _ in range(100):                    # type only once the shell shows its prompt
                pump(0.2)
                if b"pt-ready" in b"".join(buf):
                    break
            else:
                self.fail("the shell never showed its prompt; the screen ends with:\n" + screen())
            os.write(fd, b"box1scan\r")             # no host on the line: the hook leaves it
            pump(4)
            self.assertEqual(ports(), [445], "a command with no host on its line is read before exit;"
                                             " the screen ends with:\n" + screen())
            os.write(fd, b"nmap -sV 10.10.10.5\r")  # a host on the line: the hook reads it at once
            pump(2)
            self.assertEqual(ports(), [22, 80, 445])
            os.write(fd, b"evil\r")                 # forged markers in a target's output
            pump(4)
            os.write(fd, b"nmap -p22 10.10.10.5\r")
            pump(2)
            os.write(fd, b"nmap 8.8.8.8\r")         # out of scope: blocked, never runs
            pump(2)
            os.write(fd, b"exit\r")
            pump(4)
        finally:                                    # a failed check must not leave the capture running
            for _ in range(50):
                try:
                    if os.waitpid(pid, os.WNOHANG)[0]:
                        break
                except ChildProcessError:
                    break
                time.sleep(0.1)
            else:
                os.kill(pid, 9)
                os.waitpid(pid, 0)
            os.close(fd)
        out = b"".join(buf).decode("utf-8", "replace")
        self.assertIn("BLOCKED", out)
        self.assertNotIn("hook did not load", out)
        cmds = [c["cmd"] for c in sb.state()["commands"]]
        self.assertEqual(cmds, ["box1scan", "nmap -sV 10.10.10.5", "evil", "nmap -p22 10.10.10.5"],
                         "a forged marker adds no command, and a forged bracket hides none")
        self.assertIn(3306, ports(), "the forging command's own output is still read")

    def test_bash(self):
        self.drive("/bin/bash")

    @unittest.skipUnless(shutil.which("zsh"), "zsh is not installed")
    def test_zsh(self):
        self.drive(shutil.which("zsh"))


if __name__ == "__main__":
    unittest.main()
