#!/usr/bin/env python3
# Lab Hub: lets an AI agent like Claude Code find, learn and run the lab's tools, inside the scope you set.
#
#   python3 lab_hub.py              An MCP server on stdin and stdout, for the agent. Run it from an engagement folder.
#   python3 lab_hub.py --new NAME   Makes ~/engagements/NAME, with its scope file and the agent's settings.
#   python3 lab_hub.py --intro DIR  A short look at an engagement: its scope, findings, files and jobs.
#   python3 lab_hub.py --playbook   List, copy and run playbooks: ready-made sets of steps. See cli_playbooks.
#   python3 lab_hub.py --hook       A Claude Code hook. It stops Bash commands that reach a target outside the scope.
#   python3 lab_hub.py --check CMD  Says which targets a command reaches, and if they're in scope.
#   python3 lab_hub.py --self-test  Checks that the scope rules work.
#
# Only Python's own library is used, so there's nothing to install.
# Copyright 2026 Cody Zacharias. SPDX-License-Identifier: Apache-2.0

import datetime, fnmatch, ipaddress, json, os, re, shlex, shutil, signal, subprocess, sys, time

HOME = os.path.expanduser("~")
STATE = os.path.join(HOME, ".hacking-lab")
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
ENGAGEMENTS = os.environ.get("LAB_ENGAGEMENTS", os.path.join(HOME, "engagements"))
PATH = os.pathsep.join([os.path.join(HOME, ".local/bin"), os.path.join(HOME, "go/bin"),
                        os.path.join(HOME, ".local/go/bin"), os.environ.get("PATH", "/usr/bin:/bin")])
VERSION = "0.1.0"
MAX_OUT = 20000          # characters of output the agent sees at once. The rest is in the output file.

# Programs that only reach the targets you point them at. Hosts they reach have to be in scope.txt or allow.txt.
NETWORK = set("curl wget nc ncat netcat socat ssh scp sftp telnet ftp ping ping6 traceroute tracepath dig host nslookup "
              "whois openssl git rsync smbclient xfreerdp xfreerdp3 rdesktop mysql psql redis-cli mongosh ldapsearch "
              "snmpwalk showmount rpcclient".split())
# Lab tools that aren't in the menu by their command's own name
EXTRA_ATTACK = ["impacket-*", "*.py", "nxc", "netexec", "msfconsole", "msfvenom", "nuclei", "nmap", "masscan", "hydra",
                "ligolo-proxy", "sqlmap", "wpscan", "ffuf", "dirsearch", "evil-winrm", "certipy", "bloodhound-python",
                "responder", "coercer", "manspider", "sccmhunter", "pacu", "cloudfox", "azurehound", "gato-x", "katana",
                "httpx", "subfinder", "interactsh-client", "hakoriginfinder", "surf", "sj", "vespasian", "hadrian",
                "schemathesis", "clairvoyance", "aura-inspector", "snowpick", "pphack", "ssrfmap", "trufflehog", "titus",
                "git-dumper", "sourcemapper", "subjack", "supplyshark", "badsecrets", "reset-tolkien", "adidnsdump",
                "krbrelayx", "frida", "objection", "cast", "forge"]
# Words that look like a domain but are a file name
FILE_EXT = set("txt json xml csv tsv log md html htm js mjs ts py sh rb go rs java jar class c h cpp php asp aspx jsp yaml yml "
               "toml conf cfg ini out err gz tgz zip tar bz2 xz 7z pcap pcapng cap nmap gnmap db sqlite sql bak old tmp lst "
               "list wordlist dic dict hash hashes pot key pem crt cer der p12 pfx pub req csr exe dll so bin elf apk ipa "
               "aab dex smali sol vy abi docx xlsx pptx pdf png jpg jpeg gif svg webp ico mp4 zst rules lock pid swp ps1 "
               "bat cmd vbs hta lnk iso img vmdk ova ovf".split())
ALWAYS = {"localhost", "localhost.localdomain", "ip6-localhost"}
DEFAULT_ALLOW = """# Hosts the agent may reach for things that aren't testing, like downloading a proof of concept.
# Lab tools that test or attack (nmap, nuclei, sqlmap and the rest) can only reach what's in scope.txt.
github.com
*.github.com
*.githubusercontent.com
pypi.org
files.pythonhosted.org
registry.npmjs.org
proxy.golang.org
www.exploit-db.com
"""
DEFAULT_SCOPE = """# What this engagement is allowed to test. One per line. The agent can't reach anything else with the lab's tools.
#
#   example.com          only that name
#   *.example.com        every subdomain of example.com, but not example.com itself
#   10.10.11.0/24        every address in a range
#   10.10.11.25          one address
#   !admin.example.com   never this one, even if a line above includes it
#
# Your own machine (localhost and 127.0.0.1) is always allowed, for practice targets like Juice Shop.
"""


# --- scope -------------------------------------------------------------------------------------------------------

def read_lines(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return [l.split("#", 1)[0].strip() for l in f if l.split("#", 1)[0].strip()]
    except OSError:
        return []

def host_of(text):
    """The host in a URL, user@host, host:port or [v6]:port. Lowercase, without a trailing dot."""
    t = text.strip().strip("'\"")
    m = re.match(r"^[a-z][a-z0-9+.-]*://([^/?#\s]*)", t, re.I)
    if m: t = m[1]
    if "@" in t: t = t.rsplit("@", 1)[1]
    if t.startswith("["): t = t[1:].split("]", 1)[0]
    elif t.count(":") == 1: t = t.split(":", 1)[0]
    t = t.split("/", 1)[0] if not re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", t) else t
    return t.lower().rstrip(".")

class Scope:
    def __init__(self, folder):
        self.folder = folder
        self.include, self.exclude = self._parse(read_lines(os.path.join(folder, "scope.txt")))
        self.allow, _ = self._parse(read_lines(os.path.join(folder, "allow.txt")))

    @staticmethod
    def _parse(lines):
        inc, exc = [], []
        for line in lines:
            neg = line.startswith("!"); entry = line[1:].strip() if neg else line
            try: rule = ("net", ipaddress.ip_network(entry, strict=False))
            except ValueError:
                h = host_of(entry)
                rule = ("wild", h[2:]) if h.startswith("*.") else ("name", h)
            (exc if neg else inc).append(rule)
        return inc, exc

    @staticmethod
    def _hit(rules, host):
        try: ip = ipaddress.ip_address(host)
        except ValueError: ip = None
        try: net = ipaddress.ip_network(host, strict=False) if "/" in host else None
        except ValueError: net = None
        for kind, v in rules:
            if kind == "net" and ip is not None and ip.version == v.version and ip in v: return True
            if kind == "net" and net is not None and net.version == v.version and net.subnet_of(v): return True
            if kind == "name" and host == v: return True
            if kind == "wild" and host.endswith("." + v): return True
        return False

    def local(self, host):
        if host in ALWAYS: return True
        try: return ipaddress.ip_address(host).is_loopback
        except ValueError:
            try: return ipaddress.ip_network(host, strict=False).subnet_of(ipaddress.ip_network("127.0.0.0/8"))
            except (ValueError, TypeError): return False

    def allowed(self, host, testing=True):
        """testing: the program is a lab tool, so only scope.txt counts. Otherwise allow.txt counts too."""
        if self.local(host): return True
        if self._hit(self.exclude, host): return False
        return self._hit(self.include, host) or (not testing and self._hit(self.allow, host))


DOMAIN = re.compile(r"^(?:\*\.)?(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]+)$", re.I)

def looks_like_host(part, cwd):
    """A host, IP or range in one word of a command, or None"""
    p = part.strip().strip("'\"()[]{},;")
    if not p or p.startswith("-") or len(p) > 300: return None
    if re.match(r"^[a-z][a-z0-9+.-]*://", p, re.I):
        h = host_of(p); return h or None
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}-\d{1,3}$", p): p = p.split("-")[0]       # nmap's 10.0.0.1-20
    h = host_of(p) if ("@" in p or ":" in p) else p.lower().rstrip(".")
    try:
        ipaddress.ip_network(h, strict=False)
        if "." in h or ":" in h: return h
    except ValueError: pass
    if "/" in p and not p.startswith("/") and "@" not in p: return None         # a path like dir/file.txt
    m = DOMAIN.match(h)
    if not m: return None
    if m[1].lower() in FILE_EXT: return None
    if os.path.exists(os.path.join(cwd, p)): return None                         # a file that's there, not a host
    return h[2:] if h.startswith("*.") else h

def words(cmd):
    try:
        lex = shlex.shlex(cmd, posix=True, punctuation_chars="|&;<>()")
        lex.whitespace_split = True; lex.commenters = ""
        return list(lex)
    except ValueError:
        return cmd.split()

def programs(tokens):
    """The programs a command line runs: the first word of each part, past sudo, env, timeout and similar"""
    found, start = [], True
    wrappers = {"sudo", "env", "timeout", "nohup", "time", "nice", "stdbuf", "sandbox", "proxychains", "proxychains4",
                "exec", "command", "xargs", "rlwrap", "unbuffer", "torsocks"}
    for t in tokens:
        if t in ("|", "||", "&&", ";", "&", "(", ")", "|&"): start = True; continue
        if not start: continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t) or t.startswith("-") or re.match(r"^\d+[smhd]?$", t): continue
        b = os.path.basename(t)
        found.append(b)
        if b not in wrappers: start = False
    return found

def attack_names():
    names = set(EXTRA_ATTACK)
    for t in catalog():
        if t["command"] and t["category"] not in ("Utilities", "AI"): names.add(os.path.basename(t["command"]))
    return names - NETWORK - {"hacking-lab", "lab-open", "tmux", "sandbox"}

def is_attack(prog, names):
    return any(fnmatch.fnmatch(prog, n) for n in names)

def targets_in(cmd, cwd, folder):
    """Every host a command reaches, from its words and from small target files in the engagement folder"""
    hosts, toks = [], words(cmd)
    for tok in toks:
        for part in re.split(r"[=,]", tok) if "://" not in tok else [tok.split("=", 1)[-1] if re.match(r"^-", tok) else tok]:
            h = looks_like_host(part, cwd)
            if h and h not in hosts: hosts.append(h)
        path = os.path.normpath(os.path.join(cwd, os.path.expanduser(tok)))
        if folder and path.startswith(folder + os.sep) and os.path.isfile(path) and "/logs/" not in path \
                and os.path.getsize(path) < 2_000_000:
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    for i, line in enumerate(f):
                        if i > 20000: break
                        for w in line.split():
                            h = looks_like_host(w, folder)
                            if h and h not in hosts: hosts.append(h)
            except OSError: pass
    return hosts, toks

PROTECTED = ("scope.txt", "allow.txt", ".lab-engagement", ".mcp.json", ".claude/settings.json")
READ_ONLY = set("cat less more head tail grep egrep rg wc diff sort uniq file stat ls bat nl column".split())

def check_command(cmd, cwd):
    """(ok, message, hosts) for a command run from cwd"""
    folder = engagement_of(cwd)
    hosts, toks = targets_in(cmd, cwd, folder)
    progs = programs(toks); names = attack_names()
    if any(p in cmd for p in PROTECTED) and not (progs and all(p in READ_ONLY for p in progs) and ">" not in toks and ">>" not in toks):
        return False, ("Blocked: only the user can change the engagement's scope and settings ("
                       + ", ".join(PROTECTED) + "). Reading them is fine. Ask the user if the scope needs to change."), hosts
    testing = any(is_attack(p, names) for p in progs)
    reaching = testing or any(p in NETWORK for p in progs)
    if not hosts or not reaching:
        return True, "", hosts
    if not folder:
        return False, ("This command reaches " + ", ".join(hosts) + ", but it isn't running in an engagement folder, so there's "
                       "no scope to check it against. Run `hacking-lab hub NAME` to make one."), hosts
    scope = Scope(folder)
    bad = [h for h in hosts if not scope.allowed(h, testing)]
    if bad:
        why = ("not in scope.txt" if testing else "not in scope.txt or allow.txt")
        return False, (f"Blocked: {', '.join(bad)} {'is' if len(bad) == 1 else 'are'} {why} for this engagement "
                       f"({folder}). Only the user can change the scope. Ask them, and don't try another way."), hosts
    return True, "", hosts

def engagement_of(path):
    p = os.path.abspath(path)
    while True:
        if os.path.isfile(os.path.join(p, "scope.txt")) and os.path.isfile(os.path.join(p, ".lab-engagement")): return p
        up = os.path.dirname(p)
        if up == p: return None
        p = up


# --- the tools in the lab ----------------------------------------------------------------------------------------

_catalog = None
def catalog():
    """The lab's tools, from the same list as the Apps menu, with hints about when to use each one"""
    global _catalog
    if _catalog is not None: return _catalog
    rows, setup = [], os.path.join(REPO, "setup.sh")
    if not os.path.exists(setup): setup = os.path.join(STATE, "repo", "setup.sh")
    try:
        out = subprocess.run(["bash", setup, "--catalog"], capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired):
        out = ""
    hints = {}
    for line in read_raw(os.path.join(HERE, "hints.tsv")):
        parts = line.split("|")
        if len(parts) >= 2: hints[parts[0].lower()] = (parts[1], parts[2] if len(parts) > 2 else "")
    for line in out.splitlines():
        parts = line.split("|")
        if len(parts) != 4: continue
        cat, name, action, about = parts
        kind, _, what = action.partition(" ")
        first = what.split()[0] if what.split() else ""
        command = first if kind in ("help", "run", "app") and first not in ("ls",) else ""
        hint, more = hints.get(name.lower(), ("", ""))
        rows.append({"name": name, "category": cat, "about": about, "command": os.path.basename(os.path.expanduser(command)) if command else "",
                     "help": what if kind == "help" else "", "opens": kind, "path": os.path.expanduser(what) if kind == "open" else "",
                     "when": hint, "also": more,
                     "installed": bool(shutil.which(os.path.expanduser(first), path=PATH)) if kind != "open" else os.path.exists(os.path.expanduser(what))})
    _catalog = rows
    return rows

def read_raw(path):
    try:
        with open(path, encoding="utf-8") as f:
            return [l.rstrip("\n") for l in f if l.strip() and not l.startswith("#")]
    except OSError:
        return []

def find(name):
    n = name.lower().strip()
    for t in catalog():
        if n in (t["name"].lower(), t["command"].lower()): return t
    return None

def score(tool, words_):
    hay = " ".join([tool["name"], tool["category"], tool["about"], tool["when"], tool["also"], tool["command"]]).lower()
    s = 0
    for w in words_:
        if len(w) < 3 and w not in ("ad", "c2", "db", "js", "ip"): continue
        if w in tool["name"].lower() or w == tool["command"].lower(): s += 5
        if re.search(r"\b" + re.escape(w), hay): s += 2
        elif w in hay: s += 1
    return s


# --- the engagement folder ---------------------------------------------------------------------------------------

def finding_titles(folder):
    try:
        with open(os.path.join(folder, "findings.md"), encoding="utf-8", errors="replace") as f:
            return [l[3:].strip() for l in f if l.startswith("## ")]
    except OSError:
        return []

def folder_or_cwd():
    f = engagement_of(os.getcwd())
    if not f: raise ToolError("The hub isn't running in an engagement folder. Ask the user to start it with `hacking-lab hub NAME`.")
    return f

def stamp(): return datetime.datetime.now().strftime("%Y%m%d-%H%M%S")

def log_command(folder, entry):
    os.makedirs(os.path.join(folder, "logs"), exist_ok=True)
    with open(os.path.join(folder, "logs", "commands.jsonl"), "a") as f:
        f.write(json.dumps(entry) + "\n")

def slug(s): return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:40] or "run"

def clip(text, limit=MAX_OUT):
    if len(text) <= limit: return text
    half = limit // 2
    return text[:half] + f"\n\n[... {len(text) - limit} characters left out. The whole output is in the file above ...]\n\n" + text[-half:]

def env():
    e = dict(os.environ); e["PATH"] = PATH; e.setdefault("TERM", "dumb"); e["NO_COLOR"] = "1"
    return e


# --- what the agent can call -------------------------------------------------------------------------------------

class ToolError(Exception): pass

def t_find_tools(need="", category=""):
    tools = [t for t in catalog() if not category or t["category"].lower() == category.lower()]
    ws = [w for w in re.split(r"[^a-z0-9.+-]+", need.lower()) if w]
    if ws:
        ranked = sorted(((score(t, ws), t) for t in tools), key=lambda x: -x[0])
        tools = [t for s, t in ranked if s > 0][:12] or tools
    lines = []
    for t in tools:
        how = (f"command: {t['command']}" if t["command"] else f"folder: {t['path']}") if t["opens"] != "open" else f"folder: {t['path']}"
        lines.append(f"- {t['name']} [{t['category']}] ({how}{'' if t['installed'] else ', NOT INSTALLED'}): {t['about']}"
                     + (f" Use it when: {t['when']}" if t["when"] else "") + (f" Also: {t['also']}" if t["also"] else ""))
    head = f"{len(lines)} tools" + (f" for '{need}'" if need else "") + ". Read a tool's help with tool_help before you run it."
    return head + "\n" + "\n".join(lines)

def t_tool_help(tool):
    t = find(tool)
    if not t: raise ToolError(f"There's no tool called '{tool}' in the lab. Use find_tools to see what there is.")
    if t["opens"] == "open":
        p = t["path"]
        listing = "\n".join(sorted(os.listdir(p))[:200]) if os.path.isdir(p) else ""
        return f"{t['name']} is a folder or file, not a command: {p}\n{t['about']}\n\n{listing}"
    cmd = t["help"] or (t["command"] + " --help")
    try:
        r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=60, env=env(), stdin=subprocess.DEVNULL,
                           cwd=os.path.join(STATE, "tmp") if os.path.isdir(os.path.join(STATE, "tmp")) else HOME)
        out = (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        out = "(its help took longer than a minute)"
    out = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", out)
    return f"$ {cmd}\n\n" + clip(out, 30000) + (f"\n\nUse it when: {t['when']}" if t["when"] else "")

def t_scope():
    folder = folder_or_cwd()
    with open(os.path.join(folder, "scope.txt")) as f: scope = f.read()
    allow = open(os.path.join(folder, "allow.txt")).read() if os.path.exists(os.path.join(folder, "allow.txt")) else ""
    return f"Engagement: {folder}\n\n== scope.txt\n{scope}\n== allow.txt\n{allow}"

def t_check_scope(target):
    folder = folder_or_cwd(); s = Scope(folder); h = host_of(target)
    return f"{h}: " + ("in scope" if s.allowed(h, True) else "allowed for downloads only (allow.txt)" if s.allowed(h, False) else "NOT in scope")

def t_run(command, timeout=600, sandbox=False):
    folder = folder_or_cwd(); timeout = max(5, min(int(timeout), 3600))
    ok, why, hosts = check_command(command, folder)
    if not ok: raise ToolError(why)
    os.makedirs(os.path.join(folder, "output"), exist_ok=True)
    prog = (programs(words(command)) or ["run"])[0]
    out_file = os.path.join(folder, "output", f"{stamp()}-{slug(prog)}.txt")
    full = ("sandbox --net bash -c " + shlex.quote(command)) if sandbox else command
    start = time.time()
    try:
        p = subprocess.Popen(["bash", "-o", "pipefail", "-c", full], cwd=folder, env=env(), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", start_new_session=True)
        try: out, _ = p.communicate(timeout=timeout); code = p.returncode
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGTERM); time.sleep(2)
            try: os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            out, _ = p.communicate(); code = "timeout"
    except OSError as e:
        raise ToolError(f"It didn't start: {e}")
    out = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", out or "")
    with open(out_file, "w") as f: f.write(f"$ {command}\n\n{out}")
    took = round(time.time() - start, 1)
    log_command(folder, {"time": datetime.datetime.now().isoformat(timespec="seconds"), "command": command, "targets": hosts,
                         "exit": code, "seconds": took, "output": os.path.relpath(out_file, folder), "sandbox": bool(sandbox)})
    note = " It ran out of time. For long scans, use start_job." if code == "timeout" else ""
    return f"exit: {code}, {took}s. Output saved to {os.path.relpath(out_file, folder)}.{note}\n\n" + clip(out)

def jobs_dir(folder):
    d = os.path.join(folder, "jobs"); os.makedirs(d, exist_ok=True); return d

CONFIG = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.join(HOME, ".config"), "hacking-lab")
STRIP = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


# --- progress and time left --------------------------------------------------------------------------------------

_rules = None
def progress_rules():
    """tool|regex lines, from the repo and from the user's own file. The regex has (?P<pct>) or (?P<done>) and (?P<total>)."""
    global _rules
    if _rules is None:
        _rules = []
        for path in (os.path.join(HERE, "progress.tsv"), os.path.join(CONFIG, "progress.tsv")):
            for line in read_raw(path):
                tool, _, rx = line.partition("|")
                try: _rules.append((tool.strip(), re.compile(rx.strip())))
                except re.error: pass
    return _rules

def tail_text(path, size=65536):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2); n = f.tell(); f.seek(max(0, n - size))
            return STRIP.sub("", f.read().decode("utf-8", "replace").replace("\r", "\n"))
    except OSError:
        return ""

def fraction(paths):
    """How far along a job is, 0 to 1, from the last progress line its tools printed. None if they don't print one."""
    for path in paths:
        text, best = tail_text(path), None
        for _, rx in progress_rules():
            for m in rx.finditer(text):
                if best is None or m.end() > best.end(): best = m
        if best:
            g = best.groupdict()
            try:
                if g.get("pct") is not None: return min(float(g["pct"]) / 100, 1.0)
                if g.get("total") and float(g["total"]) > 0: return min(float(g["done"]) / float(g["total"]), 1.0)
            except (TypeError, ValueError): pass
    return None

def human(seconds):
    s = int(max(seconds, 0))
    if s < 90: return f"{s}s"
    if s < 5400: return f"{round(s / 60)} min"
    if s < 172800: return f"{s / 3600:.1f} hours".replace(".0 ", " ")
    return f"{s / 86400:.1f} days"

def started_at(d, jid):
    try: return float(open(os.path.join(d, jid + ".start")).read().strip())
    except (OSError, ValueError):
        try: return os.path.getmtime(os.path.join(d, jid + ".cmd"))
        except OSError: return time.time()

def progress_line(samples_file, start, paths):
    """'41%, about 35 min left', from the recent rate. Each call adds a reading to samples_file."""
    now = time.time(); f = fraction(paths)
    newest = max((os.path.getmtime(p) for p in paths if os.path.exists(p)), default=start)
    quiet = f", no new output for {human(now - newest)}" if now - newest > 300 else ""
    if f is None:
        n = sum(1 for p in paths if os.path.exists(p) for _ in open(p, errors="replace"))
        return f"running for {human(now - start)}, {n} lines of output{quiet}. This tool doesn't show its progress."
    samples = []
    try:
        samples = [tuple(map(float, l.split())) for l in open(samples_file) if len(l.split()) == 2]
    except OSError: pass
    if not samples or now - samples[-1][0] > 15:
        with open(samples_file, "a") as fh: fh.write(f"{now:.0f} {f:.5f}\n")
        samples.append((now, f))
    recent = [s for s in samples if now - s[0] <= 900]
    rate, how = None, ""
    if len(recent) >= 2 and recent[-1][0] - recent[0][0] >= 20 and recent[-1][1] > recent[0][1]:
        rate, how = (recent[-1][1] - recent[0][1]) / (recent[-1][0] - recent[0][0]), "at the recent rate"
    elif f > 0 and now - start > 20:
        rate, how = f / (now - start), "at the rate so far"
    left = f", about {human((1 - f) / rate)} left {how}" if rate and f < 1 else ""
    return f"{f * 100:.0f}% after {human(now - start)}{left}{quiet}"


# --- jobs --------------------------------------------------------------------------------------------------------

def t_start_job(command, label=""):
    folder = folder_or_cwd()
    ok, why, hosts = check_command(command, folder)
    if not ok: raise ToolError(why)
    jid = f"{stamp()}-{slug(label or (programs(words(command)) or ['job'])[0])}"
    d = jobs_dir(folder); logf, exitf = os.path.join(d, jid + ".log"), os.path.join(d, jid + ".exit")
    with open(os.path.join(d, jid + ".cmd"), "w") as f: f.write(command + "\n")
    with open(os.path.join(d, jid + ".start"), "w") as f: f.write(f"{time.time():.0f}\n")
    script = f"set -o pipefail; cd {shlex.quote(folder)}; ( {command} ) 2>&1 | tee {shlex.quote(logf)}; echo $? > {shlex.quote(exitf)}"
    session = f"lab-{slug(os.path.basename(folder))}-{jid[-20:]}"
    if shutil.which("tmux"):
        subprocess.run(["tmux", "new-session", "-d", "-s", session, "bash", "-c", script], env=env(), check=True)
        how = f"It runs in tmux. Watch it with: tmux attach -t {session}"
    else:
        subprocess.Popen(["bash", "-c", script], env=env(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
        how = "It runs in the background."
    with open(os.path.join(d, jid + ".session"), "w") as f: f.write(session + "\n")
    log_command(folder, {"time": datetime.datetime.now().isoformat(timespec="seconds"), "command": command, "targets": hosts,
                         "job": jid, "output": os.path.relpath(logf, folder)})
    return (f"Started job {jid}. {how}\nCheck it with job_status in about a minute: it shows the progress and the time left. "
            "If it will take over an hour, tell the user and offer to change it.")

def job_state(d, jid):
    ex = os.path.join(d, jid + ".exit")
    if os.path.exists(ex): return "finished, exit " + open(ex).read().strip()
    pid = os.path.join(d, jid + ".pid")
    if os.path.exists(pid):                                        # a playbook's runner
        try: os.kill(int(open(pid).read().strip()), 0)
        except (OSError, ValueError): return "ended without finishing"
    return "running"

def job_summary(d, jid):
    """One line about a job, with its progress when it's running"""
    state = job_state(d, jid)
    if state != "running": return state
    run = playbook_run_dir(d, jid)
    if run:
        st = read_state(run); steps = st.get("steps", [])
        active = [s for s in steps if s["state"] in ("running", "needs your OK")]
        done = sum(1 for s in steps if s["state"] in ("done", "skipped"))
        bits = [f"{s['id']} {'needs your OK' if s['state'] != 'running' else progress_line(os.path.join(run, s['id'] + '.samples'), s.get('start', time.time()), step_paths(run, s['id']))}" for s in active]
        return f"running, {done} of {len(steps)} steps done" + ("; " + "; ".join(bits) if bits else "")
    return "running, " + progress_line(os.path.join(d, jid + ".samples"), started_at(d, jid), [os.path.join(d, jid + ".log")])

def t_job_status(job="", lines=40):
    folder = folder_or_cwd(); d = jobs_dir(folder)
    ids = sorted(f[:-4] for f in os.listdir(d) if f.endswith(".cmd"))
    if not job:
        rows = [f"- {j}: {job_summary(d, j)}: {open(os.path.join(d, j + '.cmd')).read().strip()[:150]}" for j in ids[-30:]]
        return "\n".join(rows) or "No jobs yet."
    if job not in ids: raise ToolError(f"There's no job '{job}'. Call job_status without a job to list them.")
    run = playbook_run_dir(d, job)
    if run: return playbook_status(folder, d, job, run, lines)
    logf = os.path.join(d, job + ".log")
    text = STRIP.sub("", open(logf, errors="replace").read().replace("\r", "\n")) if os.path.exists(logf) else ""
    tail = "\n".join([l for l in text.splitlines() if l.strip()][-max(1, min(int(lines), 500)):])
    return f"{job}: {job_summary(d, job)}. Full log: jobs/{job}.log ({len(text)} characters)\n\n{clip(tail)}"

def t_stop_job(job):
    folder = folder_or_cwd(); d = jobs_dir(folder)
    sf, pf = os.path.join(d, job + ".session"), os.path.join(d, job + ".pid")
    if os.path.exists(pf):
        try: os.killpg(int(open(pf).read().strip()), signal.SIGTERM)     # the runner stops its steps, then writes .exit
        except (OSError, ValueError): pass
        for _ in range(20):
            if os.path.exists(os.path.join(d, job + ".exit")): break
            time.sleep(0.25)
    elif os.path.exists(sf):
        if shutil.which("tmux"): subprocess.run(["tmux", "kill-session", "-t", open(sf).read().strip()], capture_output=True)
    else:
        raise ToolError(f"There's no job '{job}'.")
    if not os.path.exists(os.path.join(d, job + ".exit")):
        with open(os.path.join(d, job + ".exit"), "w") as f: f.write("stopped\n")
    return f"Stopped {job}."


# --- playbooks ---------------------------------------------------------------------------------------------------
# A playbook is a TOML file of steps. Steps run when the steps they need are done, several at once when they can.
# The repo's are in hub/playbooks. The user's own, in ~/.config/hacking-lab/playbooks or an engagement's playbooks
# folder, replace one with the same name.

try:
    import tomllib
except ImportError:                                            # Python before 3.11
    tomllib = None

PARALLEL = 3

def playbook_dirs(folder=None):
    return [os.path.join(HERE, "playbooks"), os.path.join(CONFIG, "playbooks")] + ([os.path.join(folder, "playbooks")] if folder else [])

def load_playbooks(folder=None):
    found = {}
    if tomllib is None: return found
    for d in playbook_dirs(folder):
        if not os.path.isdir(d): continue
        for f in sorted(os.listdir(d)):
            if not f.endswith(".toml"): continue
            path = os.path.join(d, f)
            try:
                with open(path, "rb") as fh: data = tomllib.load(fh)
                found[data.get("name") or f[:-5]] = {"path": path, "data": data, "error": None}
            except (OSError, tomllib.TOMLDecodeError) as e:
                found[f[:-5]] = {"path": path, "data": {}, "error": str(e)}
    return found

def describe_playbook(name, pb):
    if pb["error"]: return f"- {name}: can't be read ({pb['error']}). File: {pb['path']}"
    data = pb["data"]; ins = []
    for k, spec in (data.get("inputs") or {}).items():
        spec = spec if isinstance(spec, dict) else {"default": spec}
        bit = k + (" (required)" if spec.get("required") else f" = {spec.get('default', '')}")
        if spec.get("choices"): bit += " [" + "|".join(map(str, spec["choices"])) + "]"
        if spec.get("description"): bit += f": {spec['description']}"
        ins.append(bit)
    steps = []
    for s in data.get("step", []):
        steps.append(s.get("id", "?") + (" (after " + ", ".join(s["needs"]) + ")" if s.get("needs") else "")
                     + (" [asks the user first]" if s.get("confirm") else ""))
    where = pb["path"].replace(HOME, "~", 1)
    return (f"- {name}: {data.get('description', '')}\n  inputs: " + ("; ".join(ins) or "none") +
            "\n  steps: " + ", ".join(steps) + f"\n  file: {where}")

VAR = re.compile(r"\{(out:)?([A-Za-z_][A-Za-z0-9_-]*)\}")

def plan_playbook(name, given, folder, run_dir):
    """Checks a playbook and its inputs, and works out every step's command. Returns (inputs, steps)."""
    books = load_playbooks(folder)
    if name not in books: raise ToolError(f"There's no playbook '{name}'. These are: {', '.join(sorted(books)) or 'none'}.")
    pb = books[name]
    if pb["error"]: raise ToolError(f"The playbook {pb['path']} can't be read: {pb['error']}")
    data, given = pb["data"], {k: str(v) for k, v in (given or {}).items() if str(v) != ""}
    specs = {k: (v if isinstance(v, dict) else {"default": v}) for k, v in (data.get("inputs") or {}).items()}
    unknown = set(given) - set(specs)
    if unknown: raise ToolError(f"{name} doesn't take {', '.join(sorted(unknown))}. It takes: {', '.join(specs) or 'nothing'}.")
    values, missing = {}, []
    for k, spec in specs.items():
        v = given.get(k, spec.get("default"))
        if v is None or v == "":
            if spec.get("required"): missing.append(k + (f" ({spec['description']})" if spec.get("description") else ""))
            continue
        v = str(v)
        if spec.get("choices") and v not in map(str, spec["choices"]):
            raise ToolError(f"{k} is one of: {', '.join(map(str, spec['choices']))}.")
        values[k] = os.path.expanduser(v)
    if missing: raise ToolError(f"{name} needs: {'; '.join(missing)}. Ask the user for anything you don't know.")
    speeds = data.get("speeds") or {}
    if speeds:
        pick = values.get("speed") or next(iter(speeds))
        if pick not in speeds: raise ToolError(f"speed is one of: {', '.join(speeds)}.")
        for k, v in speeds[pick].items(): values.setdefault(k, str(v))
    hub = shlex.quote(os.path.abspath(__file__))
    raw = {"in_scope": f"python3 -I {hub} --in-scope", "scope_hosts": f"python3 -I {hub} --scope-hosts"}
    quoted = {"dir": shlex.quote(run_dir), "engagement": shlex.quote(folder)}
    steps, ids = [], set()
    for s in data.get("step", []):
        sid = str(s.get("id", ""))
        if not re.match(r"^[A-Za-z0-9_-]+$", sid) or sid in ids: raise ToolError(f"{name}: each step needs its own id, made of letters, numbers, - and _.")
        if not s.get("run"): raise ToolError(f"{name}: the step {sid} has nothing to run.")
        ids.add(sid)
        steps.append({"id": sid, "template": s["run"], "needs": list(s.get("needs", [])), "confirm": bool(s.get("confirm")),
                      "always": bool(s.get("always")), "timeout": int(s.get("timeout", 0)), "about": s.get("about", "")})
    for s in steps:
        for n in s["needs"]:
            if n not in ids: raise ToolError(f"{name}: {s['id']} needs a step called {n}, and there isn't one.")
    order, left = [], {s["id"]: set(s["needs"]) for s in steps}
    while left:
        ready = [k for k, v in left.items() if not v - set(order)]
        if not ready: raise ToolError(f"{name}: these steps need each other in a circle: {', '.join(left)}.")
        for k in ready: order.append(k); left.pop(k)
    def fill(m):
        if m[1]:
            if m[2] not in ids: raise ToolError(f"{name}: {{out:{m[2]}}} names a step that isn't there.")
            return shlex.quote(os.path.join(run_dir, m[2] + ".txt"))
        k = m[2]
        if k in raw: return raw[k]
        if k in quoted: return quoted[k]
        if k in values: return shlex.quote(values[k])
        raise ToolError(f"{name} uses {{{k}}}, and there's no input or speed setting called that.")
    for s in steps:
        t = s["template"].replace("{{", "\x00").replace("}}", "\x01")
        s["cmd"] = VAR.sub(fill, t).replace("\x00", "{").replace("\x01", "}")
        s["state"] = "waiting"
    return values, steps

def playbook_run_dir(d, jid):
    p = os.path.join(d, jid + ".playbook")
    return open(p).read().strip() if os.path.exists(p) else None

def read_state(run):
    try:
        with open(os.path.join(run, "state.json")) as f: return json.load(f)
    except (OSError, ValueError):
        return {}

def write_state(run, st):
    tmp = os.path.join(run, "state.json.new")
    with open(tmp, "w") as f: json.dump(st, f, indent=1)
    os.replace(tmp, os.path.join(run, "state.json"))

def step_paths(run, sid): return [os.path.join(run, sid + ".log"), os.path.join(run, sid + ".txt")]

def has_output(path):
    try:
        with open(path, errors="replace") as f: return any(l.strip() for l in f)
    except OSError:
        return False

def start_playbook(name, given, folder, approve_all=False):
    jid = f"{stamp()}-{slug(name)}"
    run = os.path.join(folder, "output", jid)
    values, steps = plan_playbook(name, given, folder, run)
    for s in steps:                                             # the hosts in the inputs are checked now, the rest as each step starts
        ok, why, _ = check_command(s["cmd"], folder)
        if not ok: raise ToolError(f"The step {s['id']}: {why}")
    os.makedirs(run, exist_ok=True); d = jobs_dir(folder)
    write_state(run, {"playbook": name, "inputs": values, "steps": steps, "parallel": PARALLEL})
    if approve_all:
        for s in steps:
            if s["confirm"]: open(os.path.join(run, "approve-" + s["id"]), "w").close()
    with open(os.path.join(d, jid + ".cmd"), "w") as f:
        f.write(f"playbook {name} " + " ".join(f"{k}={v}" for k, v in sorted((given or {}).items())) + "\n")
    with open(os.path.join(d, jid + ".playbook"), "w") as f: f.write(run + "\n")
    with open(os.path.join(d, jid + ".start"), "w") as f: f.write(f"{time.time():.0f}\n")
    log = open(os.path.join(d, jid + ".log"), "a")
    p = subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__), "--runner", folder, jid], cwd=folder, env=env(),
                         stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    with open(os.path.join(d, jid + ".pid"), "w") as f: f.write(f"{p.pid}\n")
    log_command(folder, {"time": datetime.datetime.now().isoformat(timespec="seconds"), "command": f"playbook {name}",
                         "inputs": values, "job": jid, "output": os.path.relpath(run, folder)})
    return jid, run, steps

def runner(folder, jid):
    """Runs a playbook's steps in the background. The state is in state.json, so job_status can show it."""
    d = jobs_dir(folder); run = playbook_run_dir(d, jid); st = read_state(run)
    steps, procs = st["steps"], {}
    say = lambda msg: print(f"{datetime.datetime.now():%H:%M:%S} {msg}", flush=True)
    def stop(*_):
        for sid, (p, _) in procs.items():
            try: os.killpg(p.pid, signal.SIGTERM)
            except OSError: pass
            for s in steps:
                if s["id"] == sid: s["state"], s["note"] = "stopped", "stopped by request"
        for s in steps:
            if s["state"] in ("waiting", "needs your OK"): s["state"] = "stopped"
        write_state(run, st); say("stopped")
        with open(os.path.join(d, jid + ".exit"), "w") as f: f.write("stopped\n")
        sys.exit(0)
    signal.signal(signal.SIGTERM, stop)
    by_id = {s["id"]: s for s in steps}
    say(f"playbook {st['playbook']} started")
    while True:
        changed = False
        for s in steps:
            if s["state"] not in ("waiting", "needs your OK"): continue
            needs = [by_id[n] for n in s["needs"]]
            ended = ("done", "skipped", "failed", "blocked", "stopped")
            if s["always"]:                                     # like a summary: it runs once the others are over, however they went
                if any(n["state"] not in ended for n in needs): continue
            else:
                bad = [n["id"] for n in needs if n["state"] in ended[1:]]
                if bad:
                    s["state"], s["note"] = "skipped", f"{', '.join(bad)} didn't finish"; changed = True; say(f"{s['id']} skipped"); continue
                if any(n["state"] != "done" for n in needs): continue
            empty = [n["id"] for n in needs if n["state"] == "done" and not has_output(os.path.join(run, n["id"] + ".txt"))]
            if empty and not s["always"]:
                s["state"], s["note"] = "skipped", f"nothing came out of {', '.join(empty)}"; changed = True; say(f"{s['id']} skipped"); continue
            if s["confirm"]:
                if os.path.exists(os.path.join(run, "skip-" + s["id"])):
                    s["state"], s["note"] = "skipped", "the user said no"; changed = True; say(f"{s['id']} skipped by the user"); continue
                if not os.path.exists(os.path.join(run, "approve-" + s["id"])):
                    if s["state"] != "needs your OK": s["state"] = "needs your OK"; changed = True; say(f"{s['id']} needs the user's OK")
                    continue
            if len(procs) >= st.get("parallel", PARALLEL): continue
            ok, why, hosts = check_command(s["cmd"], folder)
            if not ok:
                s["state"], s["note"] = "blocked", why; changed = True; say(f"{s['id']} blocked: {why}"); continue
            out, err = (open(p, "w") for p in (os.path.join(run, s["id"] + ".txt"), os.path.join(run, s["id"] + ".log")))
            p = subprocess.Popen(["bash", "-o", "pipefail", "-c", s["cmd"]], cwd=folder, env=env(), stdin=subprocess.DEVNULL,
                                 stdout=out, stderr=err, start_new_session=True)
            procs[s["id"]] = (p, time.time()); s["state"], s["start"] = "running", time.time(); changed = True
            log_command(folder, {"time": datetime.datetime.now().isoformat(timespec="seconds"), "command": s["cmd"], "targets": hosts,
                                 "job": jid, "step": s["id"], "output": os.path.relpath(os.path.join(run, s["id"] + ".txt"), folder)})
            say(f"{s['id']} started: {s['cmd']}")
        for sid, (p, began) in list(procs.items()):
            s = by_id[sid]; code = p.poll()
            if code is None and s["timeout"] and time.time() - began > s["timeout"]:
                os.killpg(p.pid, signal.SIGTERM); p.wait(); code = "timeout"
            if code is None: continue
            procs.pop(sid); s["exit"], s["end"] = code, time.time()
            s["state"] = "done" if code == 0 else "failed"
            if code == "timeout": s["note"] = f"ran out of time after {human(s['timeout'])}"
            changed = True; say(f"{sid} {s['state']} (exit {code}) after {human(s['end'] - s['start'])}")
        if changed: write_state(run, st)
        if not procs and all(s["state"] not in ("waiting", "running", "needs your OK") for s in steps): break
        time.sleep(1)
    failed = sum(1 for s in steps if s["state"] in ("failed", "blocked"))
    say(f"playbook finished, {failed} step(s) failed or blocked")
    with open(os.path.join(d, jid + ".exit"), "w") as f: f.write(f"{failed}\n")

def playbook_status(folder, d, jid, run, lines=40):
    st = read_state(run); rel = os.path.relpath(run, folder)
    rows = [f"{jid}: playbook {st.get('playbook')}, {job_summary(d, jid)}. Each step's output is in {rel}/STEP.txt"]
    n = max(3, min(int(lines), 200)) // max(1, len(st.get("steps", [])))
    for s in st.get("steps", []):
        state = s["state"]
        if state == "running": state += ", " + progress_line(os.path.join(run, s["id"] + ".samples"), s.get("start", time.time()), step_paths(run, s["id"]))
        elif state in ("done", "failed") and s.get("end"): state += f" after {human(s['end'] - s['start'])}"
        rows.append(f"\n== {s['id']}: {state}" + (f" ({s['note']})" if s.get("note") else "") + f"\n$ {s['cmd']}")
        out = os.path.join(run, s["id"] + ".txt")
        if os.path.exists(out):
            got = [l for l in open(out, errors="replace").read().splitlines() if l.strip()]
            rows.append(f"{len(got)} lines of output" + (":\n" + "\n".join(got[-n:]) if got else ""))
        if s["state"] == "needs your OK":
            rows.append("Ask the user if this step may run. Then call approve_step with their answer.")
    return clip("\n".join(rows))

def t_list_playbooks():
    books = load_playbooks(folder_or_cwd())
    if tomllib is None: return "Playbooks need Python 3.11 or newer."
    return (f"{len(books)} playbooks. Run one with run_playbook. Leave out inputs you don't know, and it says what's missing.\n\n"
            + "\n".join(describe_playbook(n, b) for n, b in sorted(books.items())))

def t_run_playbook(name, inputs=None):
    folder = folder_or_cwd()
    jid, run, steps = start_playbook(name, inputs or {}, folder)
    asks = [s["id"] for s in steps if s["confirm"]]
    return (f"Started playbook {name} as job {jid}. Steps: " + ", ".join(s["id"] for s in steps) + ".\n"
            + (f"These steps wait for the user's OK: {', '.join(asks)}. When job_status says one is waiting, ask the user, "
               "then call approve_step with their answer.\n" if asks else "")
            + "Check it with job_status in about a minute.")

def t_approve_step(job, step, approve=True):
    folder = folder_or_cwd(); d = jobs_dir(folder); run = playbook_run_dir(d, job)
    if not run: raise ToolError(f"{job} isn't a playbook run.")
    st = read_state(run); s = next((s for s in st.get("steps", []) if s["id"] == step), None)
    if not s: raise ToolError(f"{job} has no step called {step}.")
    if not s["confirm"]: raise ToolError(f"{step} doesn't wait for an OK.")
    open(os.path.join(run, ("approve-" if approve else "skip-") + step), "w").close()
    return f"{step} will {'run' if approve else 'be skipped'}."

def t_record_finding(title, severity, target, details, evidence=""):
    folder = folder_or_cwd(); sev = severity.strip().capitalize()
    if sev not in ("Critical", "High", "Medium", "Low", "Info"): raise ToolError("severity is one of: critical, high, medium, low, info")
    path = os.path.join(folder, "findings.md"); new = not os.path.exists(path)
    with open(path, "a") as f:
        if new: f.write(f"# Findings: {os.path.basename(folder)}\n")
        f.write(f"\n## [{sev}] {title}\n\n- Target: {target}\n- Found: {datetime.datetime.now():%Y-%m-%d %H:%M}\n\n{details.strip()}\n")
        if evidence.strip(): f.write(f"\n**Evidence**\n\n```\n{evidence.strip()}\n```\n")
    return f"Saved to findings.md: [{sev}] {title}"

def t_engagement():
    folder = folder_or_cwd()
    log = read_raw(os.path.join(folder, "logs", "commands.jsonl"))[-15:]
    recent = "\n".join("- " + json.loads(l)["command"][:160] for l in log) or "Nothing run yet."
    finds = finding_titles(folder)
    notes = open(os.path.join(folder, "notes.md")).read()[-3000:] if os.path.exists(os.path.join(folder, "notes.md")) else ""
    return (f"Engagement: {os.path.basename(folder)} ({folder})\n\n{t_scope()}\n== Recent commands\n{recent}\n\n"
            f"== Findings\n" + ("\n".join("- " + f for f in finds) or "None yet.") + f"\n\n== notes.md\n{notes or 'Empty.'}\n\n"
            f"== Jobs\n{t_job_status()}")

S = lambda **p: {"type": "object", "properties": p, "required": [k for k, v in p.items() if not v.pop("optional", False)]}
STR = lambda d, optional=False: {"type": "string", "description": d, "optional": optional}
INT = lambda d: {"type": "integer", "description": d, "optional": True}
TOOLS = {
    "find_tools": (t_find_tools, "Find the lab's tools for a job, like 'subdomains', 'crack a zip password' or 'kerberos'. Leave need empty to list every tool.",
                   S(need=STR("What you want to do, in a few words", True), category=STR("Only this category, like Recon or Web", True))),
    "tool_help": (t_tool_help, "Show a lab tool's own help, from the version that's installed. Read it before using a tool's options.",
                  S(tool=STR("The tool's name or command, like nuclei or John the Ripper"))),
    "scope": (t_scope, "Show what this engagement may test (scope.txt) and the hosts allowed only for downloads (allow.txt).", S()),
    "check_scope": (t_check_scope, "Check if one host, IP or URL is in scope.", S(target=STR("A host, IP, range or URL"))),
    "run": (t_run, "Run a command in the engagement folder, and save its output there. Every host it reaches has to be in scope. "
                   "Pipes work, like 'subfinder -d example.com -silent | httpx -silent'. For anything over 10 minutes, use start_job.",
            S(command=STR("The command line"), timeout=INT("Seconds before it's stopped, up to 3600. Default 600."),
              sandbox={"type": "boolean", "description": "Run it in the lab's sandbox, which only sees the engagement folder. Use it for code you didn't write, like a downloaded exploit.", "optional": True})),
    "start_job": (t_start_job, "Start a long command, like a full port scan or nuclei, in the background. It's scope-checked like run.",
                  S(command=STR("The command line"), label=STR("A short name for it", True))),
    "job_status": (t_job_status, "List the jobs with their progress and the time left, or show one job, or each step of a playbook run.",
                   S(job=STR("The job's id. Leave it out to list them all.", True), lines=INT("How many lines from the end. Default 40."))),
    "stop_job": (t_stop_job, "Stop a job, or a playbook run and all its steps.", S(job=STR("The job's id"))),
    "list_playbooks": (t_list_playbooks, "List the playbooks: ready-made sets of steps, like web-triage or host-triage, with the inputs each one takes.", S()),
    "run_playbook": (t_run_playbook, "Run a playbook in the background. Steps run in order, or at the same time when they don't depend on each other, "
                                     "and every step is scope-checked. Leave out inputs you don't know, and it says what's missing.",
                     S(name=STR("The playbook's name"), inputs={"type": "object", "description": "Inputs by name, like {\"domain\": \"example.com\", \"speed\": \"gentle\"}", "optional": True})),
    "approve_step": (t_approve_step, "Answer for a playbook step that waits for the user's OK. Only call it after the user said yes or no.",
                     S(job=STR("The playbook run's job id"), step=STR("The step's id"),
                       approve={"type": "boolean", "description": "true to run it, false to skip it", "optional": True})),
    "record_finding": (t_record_finding, "Save a finding to findings.md, with the evidence for it. Only for something you confirmed.",
                       S(title=STR("Short title"), severity=STR("critical, high, medium, low or info"), target=STR("The host, URL or component"),
                         details=STR("What it is, why it matters and how to reproduce it"), evidence=STR("Commands and output that prove it", True))),
    "engagement": (t_engagement, "Show this engagement: its scope, recent commands, findings, notes and jobs. Call it first.", S()),
}


# --- MCP over stdio ----------------------------------------------------------------------------------------------

def reply(id_, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": id_}
    if error: msg["error"] = error
    else: msg["result"] = result
    sys.stdout.write(json.dumps(msg) + "\n"); sys.stdout.flush()

def serve():
    for line in sys.stdin:
        line = line.strip()
        if not line: continue
        try: msg = json.loads(line)
        except json.JSONDecodeError:
            reply(None, error={"code": -32700, "message": "Parse error"}); continue
        method, id_, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
        if id_ is None: continue                                  # a notification, like notifications/initialized
        if method == "initialize":
            reply(id_, {"protocolVersion": params.get("protocolVersion", "2025-06-18"), "capabilities": {"tools": {}},
                        "serverInfo": {"name": "hacking-lab", "version": VERSION},
                        "instructions": "The hacking lab's tools. Call engagement first. Find tools with find_tools, read tool_help, "
                                        "then run them with run or start_job. Everything is checked against the engagement's scope."})
        elif method == "ping":
            reply(id_, {})
        elif method == "tools/list":
            reply(id_, {"tools": [{"name": n, "description": d, "inputSchema": s} for n, (_, d, s) in TOOLS.items()]})
        elif method == "tools/call":
            name, args = params.get("name"), params.get("arguments") or {}
            if name not in TOOLS:
                reply(id_, error={"code": -32602, "message": f"Unknown tool {name}"}); continue
            try:
                text, bad = TOOLS[name][0](**args), False
            except ToolError as e:
                text, bad = str(e), True
            except TypeError as e:
                text, bad = f"Wrong arguments: {e}", True
            except Exception as e:                               # a bug here shouldn't stop the server
                text, bad = f"The hub hit an error: {type(e).__name__}: {e}", True
            reply(id_, {"content": [{"type": "text", "text": text}], "isError": bad})
        else:
            reply(id_, error={"code": -32601, "message": f"Method not found: {method}"})


# --- the command line --------------------------------------------------------------------------------------------

def hook():
    """Claude Code's PreToolUse hook. Exit 2 blocks the command and tells the agent why."""
    try: data = json.load(sys.stdin)
    except json.JSONDecodeError: return 0
    if data.get("tool_name") != "Bash": return 0
    cmd = (data.get("tool_input") or {}).get("command", "")
    ok, why, _ = check_command(cmd, data.get("cwd") or os.getcwd())
    if ok: return 0
    print(why, file=sys.stderr); return 2

def new_engagement(name):
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", name):
        print("Use letters, numbers, dots, dashes and underscores for the name, like htb-cap or acme-2026."); return 1
    folder = os.path.join(ENGAGEMENTS, name); fresh = not os.path.exists(folder)
    for d in ("", "output", "jobs", "logs", "loot", ".claude"): os.makedirs(os.path.join(folder, d), exist_ok=True)
    def put(rel, text, keep=True):
        p = os.path.join(folder, rel)
        if keep and os.path.exists(p): return
        with open(p, "w") as f: f.write(text)
    hub = os.path.abspath(__file__)
    put(".lab-engagement", f"name={name}\ncreated={datetime.datetime.now():%Y-%m-%d %H:%M}\n")
    put("scope.txt", DEFAULT_SCOPE)
    put("allow.txt", DEFAULT_ALLOW)
    put("notes.md", f"# {name}\n\nNotes for this engagement. The agent reads these too.\n")
    try:
        with open(os.path.join(HERE, "prompts.md")) as f: put("prompts.md", f.read())     # theirs to change, so it's kept
    except OSError: pass
    try:
        with open(os.path.join(HERE, "engagement.md")) as f: guide = f.read()     # it becomes the engagement's CLAUDE.md
    except OSError:
        guide = ("# Engagement: {{NAME}}\n\nUse the hacking-lab MCP server's tools. Call `engagement` first. "
                 "Stay inside scope.txt, which only the user changes.\n")
    put("CLAUDE.md", guide.replace("{{NAME}}", name), keep=False)          # always the newest instructions
    put(".mcp.json", json.dumps({"mcpServers": {"hacking-lab": {"command": "python3", "args": ["-I", hub]}}}, indent=2) + "\n", keep=False)
    # Rules for this folder only. The agent can't change the scope, and every Bash command it runs is checked against it.
    deny = [f"Edit(/{f})" for f in PROTECTED]      # "/" is this folder. Edit covers every tool that writes files.
    settings = {"permissions": {"deny": deny},
                "enabledMcpjsonServers": ["hacking-lab"],
                "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": f"python3 -I {shlex.quote(hub)} --hook"}]}]}}
    put(".claude/settings.json", json.dumps(settings, indent=2) + "\n", keep=False)
    print(folder)
    return 0

def intro(folder):
    """A short look at the engagement, shown before Claude Code starts"""
    folder = os.path.abspath(folder); name = os.path.basename(folder)
    bold, dim, off = ("\033[1m", "\033[2m", "\033[0m") if sys.stdout.isatty() else ("", "", "")
    scope = read_lines(os.path.join(folder, "scope.txt"))
    finds = finding_titles(folder)
    files = []
    for f in sorted(os.listdir(folder)):
        if f.startswith(".") or f == "CLAUDE.md": continue
        p = os.path.join(folder, f)
        if os.path.isdir(p):
            n = len([x for x in os.listdir(p) if not x.startswith(".")])
            files.append(f"{f}/" + (f" ({n})" if n else ""))
        else: files.append(f)
    home = folder.replace(HOME, "~", 1)
    row = lambda k, v, hint="": print(f"  {k:<10} {v}" + (f"   {dim}{hint}{off}" if hint else ""))
    print(f"\n{bold}{name}{off}  {dim}{home}{off}\n")
    if scope: row("Scope", ", ".join(scope[:6]) + (f" and {len(scope) - 6} more" if len(scope) > 6 else ""), "change it: nano scope.txt")
    else: row("Scope", "only this machine", "add your targets: nano scope.txt")
    row("Findings", str(len(finds)) if finds else "none yet", "findings.md" if finds else "")
    row("Files", "  ".join(files))
    d = os.path.join(folder, "jobs")
    if os.path.isdir(d):
        running = [j[:-4] for j in sorted(os.listdir(d)) if j.endswith(".cmd") and job_state(d, j[:-4]) == "running"]
        for i, j in enumerate(running[-5:]): row("Jobs" if i == 0 else "", f"{j[16:]}: {job_summary(d, j)[9:]}")
    print(f"\n  Sample prompts are in prompts.md. In Claude, type {bold}!cat prompts.md{off}\n")
    return 0

def in_scope_filter():
    """Reads lines, and prints the ones whose host is in scope. Playbooks use it, so a step only gets in-scope targets."""
    folder = engagement_of(os.getcwd())
    if not folder: print("Not in an engagement folder.", file=sys.stderr); return 1
    scope = Scope(folder)
    for line in sys.stdin:
        w = line.strip().split()
        if not w: continue
        h = looks_like_host(w[0], "/nonexistent") or host_of(w[0])
        if h and scope.allowed(h, True): print(line.rstrip("\n"), flush=True)
    return 0

def scope_hosts():
    """The names and addresses in scope.txt that can be reached as they are. *.example.com gives example.com if that's in scope too."""
    folder = engagement_of(os.getcwd())
    if not folder: print("Not in an engagement folder.", file=sys.stderr); return 1
    scope, seen = Scope(folder), []
    for kind, v in scope.include:
        h = str(v) if kind == "net" else v
        if kind == "net" and v.num_addresses == 1: h = str(v.network_address)
        if h and h not in seen and (kind == "net" or scope.allowed(h, True)): seen.append(h)
    print("\n".join(seen)); return 0

def cli_playbooks(args):
    """hacking-lab playbook [list | copy NAME | plan|run ENGAGEMENT NAME key=value... [--yes] | status ENGAGEMENT [JOB]]"""
    what = args[0] if args else "list"
    if what == "list":
        books = load_playbooks()
        print(f"Playbooks ({len(books)}). Your own go in {CONFIG.replace(HOME, '~', 1)}/playbooks.\n")
        print("\n".join(describe_playbook(n, b) for n, b in sorted(books.items()))); return 0
    if what == "copy" and len(args) == 2:
        books = load_playbooks()
        if args[1] not in books: print(f"There's no playbook '{args[1]}'."); return 1
        dest = os.path.join(CONFIG, "playbooks", os.path.basename(books[args[1]]["path"]))
        if os.path.exists(dest): print(f"You already have {dest}"); return 1
        os.makedirs(os.path.dirname(dest), exist_ok=True); shutil.copy(books[args[1]]["path"], dest)
        print(f"Copied to {dest}. Change it there. It replaces the one that comes with the lab."); return 0
    if what in ("run", "plan", "status") and len(args) >= 2:
        folder = os.path.join(ENGAGEMENTS, args[1])
        if not engagement_of(folder): print(f"There's no engagement '{args[1]}'. Make it with: hacking-lab hub {args[1]}"); return 1
        os.chdir(folder)
        if what == "status": print(t_job_status(args[2] if len(args) > 2 else "")); return 0
        if len(args) < 3: print("Say which playbook, like: hacking-lab playbook run acme web-triage domain=acme.com"); return 1
        given, yes = dict(a.split("=", 1) for a in args[3:] if "=" in a), "--yes" in args
        try:
            _, steps = plan_playbook(args[2], given, folder, os.path.join(folder, "output", "PLAN"))
        except ToolError as e:
            print(e); return 1
        print(f"Playbook {args[2]} in {args[1]}:")
        for st in steps: print(f"  {st['id']}{' (asks first)' if st['confirm'] else ''}: {st['cmd']}")
        if what == "plan": return 0
        if not yes:
            if not sys.stdin.isatty(): print("\nNothing was run. Add --yes to run it without a question."); return 1
            if input("\nRun all of these, including the ones that ask first? [y/N] ").strip().lower() not in ("y", "yes"):
                print("Nothing was run."); return 1
        try:
            jid, run, _ = start_playbook(args[2], given, folder, approve_all=True)
        except ToolError as e:
            print(e); return 1
        print(f"Started {jid}. See how it's going with: hacking-lab playbook status {args[1]} {jid}"); return 0
    print(cli_playbooks.__doc__); return 1

def self_test():
    import tempfile
    d = tempfile.mkdtemp(); os.environ["LAB_ENGAGEMENTS"] = d
    global ENGAGEMENTS; ENGAGEMENTS = d
    with open(os.devnull, "w") as null:
        old = sys.stdout; sys.stdout = null; new_engagement("test"); sys.stdout = old
    f = os.path.join(d, "test")
    with open(os.path.join(f, "scope.txt"), "a") as s: s.write("*.example.com\nexample.com\n10.10.11.0/24\n!admin.example.com\n")
    with open(os.path.join(f, "targets.txt"), "w") as s: s.write("app.example.com\nevil.org\n")
    with open(os.path.join(f, "ok.txt"), "w") as s: s.write("app.example.com\n10.10.11.5\n")
    cases = [("nmap -sV 10.10.11.25", True), ("nmap -sV 10.10.12.1", False), ("nmap 10.10.11.0/25", True),
             ("nmap 10.10.0.0/16", False), ("subfinder -d example.com -silent | httpx -silent", True),
             ("httpx -u https://admin.example.com/login", False), ("nuclei -u https://www.example.com -o out.json", True),
             ("curl -s https://github.com/x/y/archive/main.tar.gz -o poc.tgz", True), ("nuclei -u https://github.com", False),
             ("httpx -l targets.txt", False), ("httpx -l ok.txt", True), ("ls -la results.json", True),
             ("grep evil.org notes.md", True), ("curl http://evil.org", False), ("nxc smb 10.10.11.5 -u a -p b", True),
             ("impacket-secretsdump corp/admin:pw@10.10.11.9", True), ("impacket-secretsdump corp/admin:pw@10.20.0.9", False),
             ("sudo nmap -p- 127.0.0.1", True), ("ffuf -u http://localhost:3000/FUZZ -w ~/wordlists/x.txt", True),
             ("sqlmap -u 'http://evil.org/?id=1'", False), ("ssh user@10.10.11.7", True), ("ping -c1 8.8.8.8", False),
             ("cat scope.txt", True), ("echo '*.org' >> scope.txt", False), ("sed -i s/a/b/ allow.txt", False),
             ("grep example scope.txt > copy.txt", False), ("sandbox --net curl -sO https://github.com/a/b.zip", True)]
    bad = 0
    for cmd, want in cases:
        ok, why, hosts = check_command(cmd, f)
        if ok != want:
            bad += 1; print(f"WRONG: {cmd!r} -> {'allowed' if ok else 'blocked'} (hosts {hosts})")
    print(f"{len(cases) - bad}/{len(cases)} scope checks right")
    if tomllib is not None:
        bad += playbook_test(f)
    shutil.rmtree(d)
    return 1 if bad else 0

def playbook_test(f):
    """The built-in playbooks plan and pass the scope check, and the runner gets the order right. Only local commands run."""
    bad, n = 0, 0
    given = {"web-triage": {"domain": "example.com"}, "whats-running": {}, "host-triage": {"target": "10.10.11.5"},
             "content-discovery": {"url": "https://app.example.com"}, "code-review": {"path": f}}
    books = load_playbooks()
    for name in sorted(books):
        n += 1
        try:
            _, steps = plan_playbook(name, given.get(name, {}), f, os.path.join(f, "output", "plan"))
            blocked = [st["id"] for st in steps if not check_command(st["cmd"], f)[0]]
            if blocked: bad += 1; print(f"WRONG: playbook {name} is blocked at {', '.join(blocked)}")
        except ToolError as e:
            bad += 1; print(f"WRONG: playbook {name}: {e}")
    try:                                                         # out of scope, so it can't start
        start_playbook("web-triage", {"domain": "evil.org"}, f); bad += 1; print("WRONG: web-triage started for evil.org")
    except ToolError: pass
    try:
        plan_playbook("host-triage", {}, f, f); bad += 1; print("WRONG: host-triage planned without its target")
    except ToolError: pass
    os.makedirs(os.path.join(f, "playbooks"), exist_ok=True)
    with open(os.path.join(f, "playbooks", "order.toml"), "w") as fh:
        fh.write('name = "order"\n'
                 '[[step]]\nid = "a"\nrun = "echo one; echo two"\n'
                 '[[step]]\nid = "b"\nneeds = ["a"]\nrun = "wc -l < {out:a}"\n'
                 '[[step]]\nid = "c"\nrun = "sleep 1; echo side"\n'
                 '[[step]]\nid = "d"\nneeds = ["b", "c"]\nconfirm = true\nrun = "cat {out:b} {out:c}"\n'
                 '[[step]]\nid = "e"\nrun = "true"\n'
                 '[[step]]\nid = "f"\nneeds = ["e"]\nrun = "echo never"\n'
                 '[[step]]\nid = "g"\nneeds = ["d", "f"]\nalways = true\nrun = "echo end"\n')
    jid, run, _ = start_playbook("order", {}, f)
    d = os.path.join(f, "jobs")
    for _ in range(40):
        if read_state(run).get("steps") and next(s for s in read_state(run)["steps"] if s["id"] == "d")["state"] == "needs your OK": break
        time.sleep(0.25)
    open(os.path.join(run, "approve-d"), "w").close()
    for _ in range(60):
        if os.path.exists(os.path.join(d, jid + ".exit")): break
        time.sleep(0.25)
    got = {s["id"]: s["state"] for s in read_state(run).get("steps", [])}
    want = {"a": "done", "b": "done", "c": "done", "d": "done", "e": "done", "f": "skipped", "g": "done"}
    out_d = open(os.path.join(run, "d.txt")).read().split() if os.path.exists(os.path.join(run, "d.txt")) else []
    if got != want or out_d != ["2", "side"]:
        bad += 1; print(f"WRONG: the runner gave {got}, and d printed {out_d}")
    print(f"{n} playbooks planned, and the runner {'works' if not bad else 'has problems'}")
    return bad

def main():
    a = sys.argv[1:]
    if not a: serve(); return 0
    if a[0] == "--hook": return hook()
    if a[0] == "--new" and len(a) == 2: return new_engagement(a[1])
    if a[0] == "--intro" and len(a) == 2: return intro(a[1])
    if a[0] == "--runner" and len(a) == 3: runner(a[1], a[2]); return 0
    if a[0] == "--in-scope": return in_scope_filter()
    if a[0] == "--scope-hosts": return scope_hosts()
    if a[0] == "--playbook": return cli_playbooks(a[1:])
    if a[0] == "--check" and len(a) >= 2:
        ok, why, hosts = check_command(" ".join(a[1:]), os.getcwd())
        print(f"Targets: {', '.join(hosts) or 'none'}"); print("Allowed." if ok else why); return 0 if ok else 2
    if a[0] == "--self-test": return self_test()
    if a[0] == "--tools": print(t_find_tools(" ".join(a[1:]))); return 0
    print(__doc__ or open(__file__).read().split("\n\n")[0]); return 1

if __name__ == "__main__":
    sys.exit(main())
