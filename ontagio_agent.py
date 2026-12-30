#!/usr/bin/env python3
"""Ontagio agent: reads this machine's logs and state, and sends only recognised facts. Python 3.9+, no packages.

    ontagio_agent.py run CONFIG       work (what the system service starts)
    ontagio_agent.py show CONFIG      print one message and send nothing
    ontagio_agent.py test CONFIG      send one harmless test event
    ontagio_agent.py status CONFIG    is it sending, what waits, what was lost
    ontagio_agent.py enroll CONFIG    exchange the one-time token on standard input for a key of its own
    ontagio_agent.py code …           show the code of this device and wait for Ontagio (install.sh uses it)

Raw log lines, user names, message texts and session ids never leave this machine. What is sent: the kind of event, the time,
the name of the log, the remote address, open ports, disk/CPU/memory use, and what is declared in the config.
It only reads; it cannot change anything here and takes no orders from Ontagio.
"""
import base64
import contextlib
import datetime
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import platform
import re
import secrets
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = "0.5.0"
WINDOWS, MAC = os.name == "nt", sys.platform == "darwin"
MAX_QUEUE = 5000
KEEP_FREE = 500                 # of the queue, for what is not read from a log
MAX_LINES = 5000                # of all logs in one round
MAX_READ = 4 * 1024 * 1024      # the same in bytes; also the longest line
SECONDS = 20                    # for one journal
ROUND_SECONDS = 40              # for all of them, so that signs of life keep coming

# --- log lines -> events. A remote person controls parts of these lines (user names, SIP headers), so the address is
# --- taken only from the place where the program itself writes it.
SSH_FAILED = re.compile(r"^Failed \S+ for .* from (\S+) port \d+(?: ssh2.*)?$")
SSH_CLOSED = re.compile(r"^Connection (?:closed|reset) by (?:authenticating|invalid) user .* (\S+) port \d+ \[preauth\]$")
SSH_ACCEPTED = re.compile(r"^Accepted \S+ for .* from (\S+) port \d+ ssh2(?:: .*)?$")
SIP_FAILED = re.compile(r"failed for '([^']+)' \(callid: ")
SIP_SECURITY = re.compile(r'\bSECURITY\[\d+\][^:]*:\s+[^:]*?SecurityEvent="(?:FailedACL|InvalidAccountID|ChallengeResponseFailed|InvalidPassword|InvalidTransport|'
                          r'RequestNotAllowed|UnexpectedAddress)",.*,RemoteAddress="IPV[46]/[A-Z]+/([^/"]+)/\d+"')
# The address and the status are written by the web server; the request between them is the visitor's, and its quotes are escaped.
WEB = re.compile(r'^(\S+) \S+ .*?\[\d{2}/\w{3}/\d{4}:[^\]"]{8,20}\] "(?:[^"\\]|\\.)*" (\d{3}) ')
_WHAT = r"(?:sign(?:ing)?[ -]?in|log(?:ging)?[ -]?(?:in|on)|auth(?:entication|orization)?|password|credentials?)"
_NO = r"(?:refused|failed|failure|denied|rejected|invalid|incorrect|wrong|blocked)"
REFUSED = re.compile(rf"\b{_WHAT}\b.{{0,40}}?\b{_NO}\b|\b{_NO}\b.{{0,25}}?\b{_WHAT}\b|\baccess denied\b|\bunauthori[sz]ed\b", re.I)
NOT_STARTED = re.compile(r"\b(?:failed to start|could not start|was not ready)\b", re.I)
SERIOUS = re.compile(r"(?:^|[\s\[|:<])(?:ERROR|CRITICAL|FATAL|PANIC|EMERGENCY)(?=$|[\s\]|:>])|\[(?:error|crit|critical|fatal|alert|emerg)\]|\blevel=\"?(?:error|critical|fatal|panic)\b")
LEVELS = {"error", "critical", "crit", "fatal", "panic", "alert", "emergency", "emerg"}
EVENT_FIELDS = ("event_type", "event", "type", "action", "msg", "message", "outcome", "error", "reason")
ADDRESS_FIELDS = ("src_ip", "source_ip", "client_ip", "remote_ip", "ip", "remote_addr", "remoteAddress", "clientip", "ip_address")


SYSLOG = re.compile(r"^.{10,120}? sshd(?:-session)?\[\d+\]: ")          # in a file each line begins with time, host and program


def parse_ssh(line):
    line = SYSLOG.sub("", line, count=1)
    m = SSH_FAILED.match(line) or SSH_CLOSED.match(line)
    if m:
        return "ssh.failed", m.group(1)
    m = SSH_ACCEPTED.match(line)
    return ("ssh.accepted", m.group(1)) if m else None


def parse_asterisk(line):
    m = SIP_SECURITY.search(line)
    if m:
        return "sip.failed", address(m.group(1))
    found = SIP_FAILED.findall(line)
    if not found:
        return None
    # More than one match: somebody wrote a false one into a header. Count it, without an address.
    return "sip.failed", found[0].rsplit(":", 1)[0].strip("[]") if len(found) == 1 else ""


def address(v):
    """A clean address, or "". For fields that hold nothing else."""
    try:
        return str(ipaddress.ip_address(v)) if isinstance(v, str) and "%" not in v else ""
    except ValueError:
        return ""


def as_object(line):
    if line[:1] == "{":
        try:
            o = json.loads(line)
            return o if isinstance(o, dict) else None
        except (ValueError, RecursionError):
            pass
    return None


def parse_web(line):
    """Access log of nginx, Apache and others that write the same form, or one JSON object per line (Caddy, Traefik)."""
    o = as_object(line)
    if o:
        r = o.get("request") if isinstance(o.get("request"), dict) else {}
        status = o.get("status", o.get("DownstreamStatus"))
        ip = next((a for a in (address(d.get(k)) for d in (r, o) for k in ("client_ip", "remote_ip", "remote_addr", "ClientHost")) if a), "")
    else:
        m = WEB.match(line)
        if not m:
            return None
        ip, status = address(m.group(1)), m.group(2)
    status = str(status)
    if status in ("401", "403"):
        return "signin.refused", ip
    return ("service.error", "") if re.fullmatch(r"5\d\d", status) else None


OWN_TYPE = re.compile(r"[a-z][a-z0-9_]{0,29}(?:\.[a-z][a-z0-9_]{0,29}){0,3}")


def own_event(line):
    """A security event that the program reports itself: one JSON object per line with "ontagio": 1 (docs/events.md). Only the fields named
    here go on; a reason must be one short word of code, so no name, number or message can travel in it. (type, address, time, facts), or None."""
    if '"ontagio"' not in line[:4000]:
        return None
    o = as_object(line)
    if not o or o.get("ontagio") != 1:
        return None

    def word(v):
        v = v.strip() if isinstance(v, str) else ""
        return v if OWN_TYPE.fullmatch(v) and not re.search(r"\d{4}", v) else ""
    if isinstance(o.get("sends"), list):
        return "", None, {"sends": [w for w in map(word, o["sends"][:40]) if w]}
    data = {"type": word(o.get("type"))}
    if not data["type"]:
        return None
    if o.get("severity") in ("info", "low", "medium", "high", "critical"):
        data["severity"] = o["severity"]
    if word(o.get("reason")):
        data["reason"] = word(o["reason"])
    if type(o.get("count")) is int and 0 < o["count"] <= 10**9:
        data["count"] = o["count"]
    ts = moment(o.get("time"))
    return address(o.get("src_ip")), ts if ts and time.time() - 6 * 86400 < ts < time.time() + 60 else None, data


def parse_app(line, words=()):
    """The log of any program, as text or as one JSON object per line. words: more texts that mean a refused sign-in.
    From free text no address is taken, because whoever signs in may write one there; a JSON field of its own is safe."""
    o, ip, serious = as_object(line), "", False
    if o:
        parts = [o[k] for k in EVENT_FIELDS if isinstance(o.get(k), str)]
        text = re.sub(r"[_.-]", " ", " ".join(p[:200] for p in parts))
        ip = next((a for a in (address(o.get(k)) for k in ADDRESS_FIELDS) if a), "")
        level = next((o[k] for k in ("level", "levelname", "severity", "log_level") if k in o), "")
        serious = isinstance(level, str) and level.lower() in LEVELS or type(level) is int and 50 <= level <= 60       # pino and bunyan count this way
        given = " ".join(p[:200] for p in parts)
    else:
        text = given = line[:400]
        serious = bool(SERIOUS.search(line[:160]))
    if REFUSED.search(text) or any(w.lower() in given.lower() for w in words):
        return "signin.refused", ip
    if NOT_STARTED.search(text):
        return "service.failed_start", ""
    return ("service.error", "") if serious else None


def parse_windows(line):
    """Our own form of a line of the Windows event log: number of the event and address. 4625: a sign-in to Windows was refused."""
    number, _, ip = line.partition(" ")
    return ("signin.refused", address(ip.strip())) if number == "4625" else None


PARSERS = {"ssh": parse_ssh, "asterisk": parse_asterisk, "web": parse_web, "app": parse_app, "windows": parse_windows}


def run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def stream(cmd, seconds):
    """The lines of a program while it writes them. OSError (TimeoutError after `seconds`) says what went wrong, after the lines that did come."""
    with tempfile.TemporaryFile() as err:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err)
        try:
            rest, skip, end = b"", False, time.monotonic() + seconds
            while True:
                left = end - time.monotonic()
                if left <= 0 or not select.select([p.stdout], [], [], left)[0]:
                    raise TimeoutError(f"{cmd[0]} did not finish in {seconds} seconds")
                block = os.read(p.stdout.fileno(), 65536)
                if not block:
                    break
                *whole, rest = (rest + block).split(b"\n")
                for line in whole:
                    if not skip:
                        yield line
                    skip = False
                if len(rest) > MAX_READ:                            # one endless line: skip it
                    rest, skip = b"", True
            try:
                code = p.wait(max(1, end - time.monotonic()))
            except subprocess.TimeoutExpired:
                raise TimeoutError(f"{cmd[0]} did not finish in {seconds} seconds") from None
            if code:
                err.seek(0)
                raise OSError(f"{cmd[0]} ended with {code}: {err.read(200).decode('utf-8', 'replace').strip()}")
        finally:
            if p.poll() is None:
                p.kill()
            p.stdout.close()
            p.wait()


def opened(path):
    """A file to read, in bytes. On Windows an ordinary open() would forbid the program that writes the log to rename it meanwhile."""
    if not WINDOWS:
        return open(path, "rb")
    import ctypes
    import msvcrt
    from ctypes import wintypes
    make = ctypes.WinDLL("kernel32", use_last_error=True).CreateFileW
    make.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    make.restype = wintypes.HANDLE
    handle = make(path, 0x80000000, 7, None, 3, 0x80, None)              # read; others may read, write and delete; it must exist
    if handle in (None, wintypes.HANDLE(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    return os.fdopen(msvcrt.open_osfhandle(handle, os.O_RDONLY), "rb")


def word_of(problem):
    """Why a log cannot be read, as one of a few words that Ontagio explains to a person. The text itself stays here."""
    if isinstance(problem, FileNotFoundError):
        return "not_found"
    if isinstance(problem, PermissionError) or "ermission" in str(problem):
        return "no_permission"
    return problem.word if isinstance(problem, Unreadable) else "unreadable"


class Unreadable(OSError):
    def __init__(self, word, text):
        super().__init__(text)
        self.word = word


def inode(path):
    try:
        return os.stat(path).st_ino
    except OSError:
        return None


def part(f, ino, pos, limit, size):
    """(lines, position after them, is there more). At most `limit` whole lines and about `size` bytes of an open file."""
    f.seek(pos)
    block, out, begin = f.read(size), [], pos
    full = len(block) == size
    if b"\n" not in block:                                          # one line longer than our share is still a line
        block += f.read(MAX_READ - len(block))
        block = block[:block.find(b"\n") + 1 or None]
    end = block.rfind(b"\n") + 1
    if not end and len(block) == MAX_READ:                          # one endless line: skip it
        end = len(block)
    for line in block[:end].splitlines(keepends=True):
        if len(out) == limit:
            return out, pos, True
        out.append((f"{ino}:{pos}:{hashlib.sha256(line).hexdigest()[:16]}", None, line.decode("utf-8", "replace").rstrip()))
        pos += len(line)
    return out, pos, full and pos > begin


class Agent:
    def __init__(self, config, state_path):
        self.c, self.path = config, state_path
        try:
            with open(state_path, encoding="utf-8") as f:
                self.state = json.load(f)
        except FileNotFoundError:
            self.state = {}
        self.queue = self.state.setdefault("queue", [])
        self.cpu, self.more, self.problems = None, False, {}       # more: a log has lines that we have not read yet
        self.turn = 0
        self.words, self.gap = {}, False                            # words: log -> why it cannot be read; gap: see tail()

    def save(self):
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(self.path)))      # mode 0600
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.state, f)
        os.replace(tmp, self.path)

    def add(self, kind, service, src_ip="", ts=None, key=None, **data):
        self.state["n"] = self.state.get("n", 0) + 1
        seed = key or f"{time.time_ns()}:{self.state['n']}"
        self.queue.append({"uid": hashlib.sha256(seed.encode()).hexdigest()[:32], "kind": kind, "service": service,
                           "ts": ts or time.time(), "src_ip": src_ip, "data": data})
        if len(self.queue) > MAX_QUEUE:
            self.lose(events=len(self.queue) - MAX_QUEUE)
            del self.queue[:-MAX_QUEUE]

    def lose(self, events=0, gaps=0):
        """Counted for ever and shown in Ontagio. gaps: a piece of a log was gone before we could read it; nobody knows how much was in it."""
        lost = self.state.setdefault("lost", {"events": 0, "gaps": 0})
        lost["events"], lost["gaps"], lost["at"] = lost["events"] + events, lost["gaps"] + gaps, time.time()

    # --- logs. Each round reads a limited part, and never more than there is room for: what is not read yet waits in the log
    # --- itself. `state` holds how far we are, together with the events that came of it, so nothing is lost and nothing skipped.
    def read_logs(self):
        """Room, bytes and time are divided among the logs still to be read, so a flood in one never hides another; what a quiet log
        leaves goes to those after it. Each round begins with another log, and the first journal of a round may take its full time."""
        self.more, logs = False, self.c.get("logs", [])
        start = self.turn % len(logs) if logs else 0
        logs, self.turn = logs[start:] + logs[:start], self.turn + 1
        size, end, first = MAX_READ, time.monotonic() + ROUND_SECONDS, True
        for i, s in enumerate(logs):
            name, rest = name_of(s), len(logs) - i
            room = self.room()
            if room <= 0:
                self.more = True
                break
            limit, share = max(1, room // rest), max(1, size // rest)
            if "journal" in s:
                left = (end - time.monotonic()) / sum("journal" in x for x in logs[i:])
                lines, problem, used = self.journal(s["journal"], limit, share, SECONDS if first else max(.1, min(SECONDS, left)))
                first = False
            elif "file" in s:
                lines, problem, used = self.tail(s["file"], limit, share)
            elif "docker" in s and not (WINDOWS or MAC):
                lines, problem, used = self.container(s["docker"], limit, share)
            else:
                lines, problem, used = self.asked(s, name, limit)
            size -= used
            self.watch(name, s["service"], problem)
            for key, ts, line in lines:
                own = own_event(line) if s["parser"] == "app" else None
                if own:
                    self.add("service.event", s["service"], own[0], own[1] or ts, f"{name}:{key}", **own[2])
                    continue
                hit = parse_app(line, s.get("refused", ())) if s["parser"] == "app" else PARSERS[s["parser"]](line)
                if hit:
                    self.add(hit[0], s["service"], hit[1], ts, f"{name}:{key}")

    def room(self):
        return min(MAX_LINES, MAX_QUEUE - KEEP_FREE - len(self.queue))

    def watch(self, name, service, problem):
        """A log that cannot be read must not look like a quiet one: a line in our own log, and from the third time in a row a ticket.
        Logs of the same service share the ticket. problem None: not known this time, so nothing changes."""
        if problem is None:
            return
        bad = self.state.setdefault("unread", {})
        if problem:
            bad[name] = bad.get(name, 0) + 1
            self.words[name] = word_of(problem)
            problem = str(problem)
            if problem != self.problems.get(name):
                print(f"cannot read {name}: {problem}", file=sys.stderr, flush=True)
            self.problems[name] = problem
            if bad[name] == 3:
                self.add("service.down", f"log: {service}")
        elif name in bad:
            self.words.pop(name, None)
            print(f"can read {name} again", file=sys.stderr, flush=True)
            same = [name_of(s) for s in self.c.get("logs", []) if s["service"] == service]
            if bad.pop(name) >= 3 and not any(bad.get(n, 0) >= 3 for n in same):
                self.add("service.up", f"log: {service}")
            self.problems.pop(name, None)

    def journal(self, unit, limit, most, seconds):
        """(lines, problem, bytes read). The position moves with every line, so whatever ends the reading, the next round goes on from there."""
        cursors = self.state.setdefault("cursors", {})
        where = ["--after-cursor", cursors[unit]] if unit in cursors else ["-n", "1"]
        out, first, n, size, moved, problem, late = [], unit not in cursors, 0, 0, False, "", False
        source = stream(["journalctl", "-u", unit, "-o", "json", "--no-pager", *where], seconds)
        try:
            for raw in source:
                n, size = n + 1, size + len(raw)
                try:
                    j = json.loads(raw)
                    at, message = int(j["__REALTIME_TIMESTAMP"]) / 1e6, j.get("MESSAGE")
                    cursors[unit], moved = str(j["__CURSOR"]), True
                    if not first and isinstance(message, str):
                        out.append((cursors[unit], at, message))
                except (ValueError, KeyError, TypeError):
                    problem = "journalctl wrote something that is not a journal entry"
                if n >= limit or size >= most:
                    break
        except OSError as exc:
            problem, late = str(exc), isinstance(exc, TimeoutError)
        finally:
            source.close()
        # Slow or interrupted, but further than before: not a problem, only more to read.
        self.more = self.more or moved and (n >= limit or size >= most or bool(problem))
        if late and seconds < SECONDS and not moved:                # it did not have its full time; that comes when it is the first
            problem = None
        return out, "" if moved else problem, size

    def tail(self, path, limit, most=MAX_READ):
        """(lines, problem, bytes read). After a rotation the rest of the old file comes first."""
        files, out, used = self.state.setdefault("files", {}), [], 0
        try:
            with opened(path) as f:
                st = os.fstat(f.fileno())
                old = files.get(path)
                if old is None:                                     # first time: only what comes from now on
                    files[path] = [st.st_ino, st.st_size]
                    return out, "", 0
                rotated = self.rotated(path, old) if old[0] != st.st_ino else None
                if old[0] != st.st_ino and not rotated or old[0] == st.st_ino and st.st_size < old[1]:
                    self.lose(gaps=1)                               # the rest of what we were reading is gone
                if rotated:
                    with opened(rotated) as g:
                        out, pos, more = part(g, old[0], old[1], limit, most)
                    used = pos - old[1]
                    if more:
                        files[path], self.more = [old[0], pos], True
                        return out, "", used
                pos = old[1] if old[0] == st.st_ino and old[1] <= st.st_size else 0        # rotated or emptied
                if len(out) < limit and used < most:
                    begin = pos
                    lines, pos, more = part(f, st.st_ino, pos, limit - len(out), most - used)
                    out, used, self.more = out + lines, used + pos - begin, self.more or more
                else:
                    self.more = True
                files[path] = [st.st_ino, pos]
        except OSError as exc:
            return out, exc, used
        return out, "", used

    def container(self, name, limit, most):
        """A Docker container on Linux: the file that Docker writes for it, found by its name. Docker itself is not asked, and its
        socket is not needed. A container made again under the same name has a new file, which is read from its beginning."""
        try:
            path = log_of_container(name, self.c.get("docker_root", "/var/lib/docker"))
        except OSError as exc:
            return [], exc, 0
        before, files = self.state.setdefault("containers", {}), self.state.setdefault("files", {})
        if before.get(name) not in (None, path):
            files.pop(before[name], None)
            files.setdefault(path, [inode(path) or 0, 0])
        before[name] = path
        lines, problem, used = self.tail(path, limit, most)
        out = []
        for key, _, line in lines:
            o = as_object(line)
            if o and isinstance(o.get("log"), str):
                out.append((key, moment(o.get("time")), o["log"].rstrip()))
        return out, problem, used

    def asked(self, s, name, limit):
        """A log that a program of the system prints: all lines since a moment. The moment and the last keys stay in `state`."""
        since = self.state.setdefault("since", {})
        old = since.get(name)
        if not old:
            since[name] = [time.time(), []]
            return [], "", 0
        try:
            found = sorted(system_log(s, old[0]), key=lambda x: x[1])
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return [], exc if isinstance(exc, OSError) else Unreadable("unreadable", f"{type(exc).__name__}"), 0
        known = set(old[1])
        new = [x for x in found if x[0] not in known][:limit]
        if new:
            self.more = self.more or len(new) == limit
            last = new[-1][1]
            since[name] = [last, [x[0] for x in found if x[1] >= last - 1 and (x[0] in known or x in new)][-2000:]]
        return new, "", 0

    def rotated(self, path, old):
        """Where the file that we were reading is now, or None."""
        return path + ".1" if inode(path + ".1") == old[0] else None

    # --- state of the server
    def ports(self):
        if WINDOWS or MAC:
            return ports_by_netstat(run("netstat", "-an", *(["-p", "tcp"] if MAC else [])))
        found = {}
        for line in run("ss", "-H", "-tulnp").splitlines():
            p = line.split()
            if len(p) < 5:
                continue
            address, _, port = p[4].rpartition(":")
            if not port.isdigit():
                continue
            local = address.strip("[]").split("%")[0]
            name = re.search(r'\(\("([^"]+)"', line)
            key = (p[0], int(port))
            public = not (local.startswith("127.") or local == "::1")
            before = found.get(key, {})
            found[key] = {"port": int(port), "proto": p[0], "process": name.group(1) if name else before.get("process", ""),
                          "public": public or before.get("public", False)}
        return [found[k] for k in sorted(found, key=lambda k: (k[1], k[0]))]

    def check_ports(self, ports):
        # High UDP ports come and go with calls and DNS questions, so only TCP and low UDP ports are compared.
        now = {f"{p['proto']}/{p['port']}": p for p in ports if p["public"] and (p["proto"] == "tcp" or p["port"] < 10000)}
        known = self.state.get("ports")
        if known is not None:
            for key in now.keys() - set(known):
                self.add("port.new", "host", port=now[key]["port"], process=now[key]["process"])
        if now or known is None:
            self.state["ports"] = sorted(set(known or []) | set(now))

    def check_services(self):
        out, before = [], self.state.setdefault("services", {})
        for s in self.c.get("services", []):
            if "url" in s:
                try:
                    with urllib.request.urlopen(s["url"], timeout=5) as r:
                        up = r.status < 500
                except urllib.error.HTTPError as exc:
                    up = exc.code < 500
                except (OSError, ValueError):
                    up = False
            else:
                up = run("systemctl", "is-active", s["unit"]).strip() == "active"
            if up != before.get(s["name"], True):
                self.add("service.up" if up else "service.down", s["name"])
            before[s["name"]] = up
            out.append({"name": s["name"], "up": up})
        names = {s["name"] for s in out}
        return out + [{"name": s["service"], "up": None} for s in self.c.get("logs", []) if s["service"] not in names]

    def load(self):
        out = {}
        if WINDOWS or MAC:
            return load_elsewhere()
        try:
            with open("/proc/stat") as f:
                v = [int(x) for x in f.readline().split()[1:9]]
            idle, total = v[3] + v[4], sum(v)
            if self.cpu and total > self.cpu[1]:
                out["cpu"] = round(100 * (1 - (idle - self.cpu[0]) / (total - self.cpu[1])))
            self.cpu = (idle, total)
            with open("/proc/meminfo") as f:
                m = {k: int(r.split()[0]) for k, r in (line.split(":") for line in f)}
            out["ram"] = round(100 * (1 - m["MemAvailable"] / m["MemTotal"]))
        except (OSError, KeyError, ValueError):
            pass
        return {k: min(100, max(0, x)) for k, x in out.items()}

    def snapshot(self):
        disks, full = [], self.state.setdefault("full", [])
        for mount in self.c.get("disks", [os.environ.get("SystemDrive", "C:") + "\\" if WINDOWS else "/"]):
            try:
                u = shutil.disk_usage(mount)
            except OSError:
                continue
            percent = round(100 * u.used / (u.used + u.free))
            disks.append({"mount": mount, "percent": percent})
            if percent >= 90 and mount not in full:
                self.add("disk.high", mount, percent=percent)
                full.append(mount)
            elif percent < 85 and mount in full:
                full.remove(mount)
        ports = self.ports()
        self.check_ports(ports)
        return {"host": self.c.get("name") or platform.node(), "os": f"{platform.system()} {platform.release()}", **self.load(),
                "disks": disks, "ports": ports, "services": self.check_services(),
                "location": self.c.get("location"), "destinations": self.c.get("destinations", [])}

    # --- sending
    def message(self):
        self.read_logs()
        snap = self.snapshot()
        return {"version": VERSION, "snapshot": snap, "events": self.queue[:400], "lost": self.state.get("lost"),
                "problems": [{"log": n, "word": w} for n, w in self.words.items() if n in self.state.get("unread", {})]}

    def send(self, msg):
        return ask(self.c, "/ingest", msg, self.c["key"])

    def step(self):
        """One round. State is saved first, so a crash repeats events (the server drops doubles) and loses none."""
        msg = self.message()
        self.save()
        while True:
            answer = self.send(msg)
            del self.queue[:len(msg["events"])]
            refused = answer.get("refused") if isinstance(answer, dict) else 0
            if refused and isinstance(refused, int):
                self.lose(events=refused)                           # Ontagio did not understand them, for example too old after a long silence
            self.state["sent_at"] = time.time()
            self.state.pop("refused", None)
            if os.environ.get("RUNTIME_DIRECTORY"):             # for the window of the icon, which may not read our state
                with contextlib.suppress(OSError), open(os.path.join(os.environ["RUNTIME_DIRECTORY"], "sent"), "w"):
                    pass
            self.save()
            if not self.queue:
                return
            msg = {"version": VERSION, "events": self.queue[:400]}

    def forever(self):
        problem = None
        while True:
            behind = False
            try:
                self.step()
                behind = self.more
                if problem:
                    print("connected again", file=sys.stderr, flush=True)
                problem = None
            except (OSError, ValueError) as exc:
                if isinstance(exc, Refused) and self.state.get("refused") != exc.word:
                    self.state["refused"] = exc.word                    # for "status": Ontagio answers, but does not want this service any more
                    with contextlib.suppress(OSError):
                        self.save()
                if str(exc) != problem:
                    problem = str(exc)
                    print(f"cannot send, will keep trying: {problem}", file=sys.stderr, flush=True)
            time.sleep(1 if behind else max(5, self.c.get("every_seconds", 15)))


def name_of(s):
    """How a log is called in the state file and in our messages."""
    return s.get("journal") or s.get("file") or ("docker:" + s["docker"] if "docker" in s else s["system"])


def moment(text):
    """2026-12-26T10:00:00.123456789Z or with an offset -> seconds; None if it is something else."""
    m = re.match(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(\.\d+)? ?(Z|[+-]\d\d:?\d\d)?", text) if isinstance(text, str) else None
    if not m:
        return None
    zone = (m.group(4) or "Z").replace("Z", "+0000").replace(":", "")
    return datetime.datetime.strptime(f"{m.group(1)} {m.group(2)} {zone}", "%Y-%m-%d %H:%M:%S %z").timestamp() + float((m.group(3) or ".0")[:7])


def log_of_container(name, root):
    folder = os.path.join(root, "containers")
    for one in os.listdir(folder):
        try:
            with open(os.path.join(folder, one, "config.v2.json"), encoding="utf-8") as f:
                c = json.load(f)
        except (FileNotFoundError, NotADirectoryError, ValueError):
            continue                                                # being made or removed at this moment
        if c.get("Name") == "/" + name:
            if not c.get("LogPath"):
                raise Unreadable("docker_driver", f"Docker does not keep the log of {name} in a file (its log driver is not json-file)")
            return c["LogPath"]
    raise Unreadable("no_container", f"there is no container called {name}")


WIN_EVENTS = """$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$f=@{LogName='%s';StartTime=[DateTimeOffset]::FromUnixTimeMilliseconds(%d).LocalDateTime%s}
try { Get-WinEvent -FilterHashtable $f -MaxEvents 5000 | ForEach-Object { @{n=$_.RecordId;t=([DateTimeOffset]$_.TimeCreated).ToUnixTimeMilliseconds();v=%s} | ConvertTo-Json -Compress } }
catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }"""


def system_log(s, since):
    """[(key, seconds, line)] of a log that only a program of the system can print."""
    def lines(*cmd):
        done = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT if cmd[0] == "docker" else subprocess.PIPE, timeout=60)
        if done.returncode:
            text = (done.stderr or done.stdout).decode("utf-8", "replace")
            raise Unreadable("no_container" if "No such container" in text else "no_docker" if cmd[0] == "docker" else "no_permission" if "nauthorized" in text or "ermission" in text
                             else "unreadable", f"{cmd[0]} ended with {done.returncode}")
        return done.stdout.decode("utf-8", "replace").splitlines()
    out = []
    if "docker" in s:                                               # Docker Desktop keeps its files inside a machine of its own
        for line in lines("docker", "logs", "--timestamps", "--since", f"{since:.3f}", s["docker"]):
            when, _, text = line.partition(" ")
            if moment(when):
                out.append((hashlib.sha256(line.encode()).hexdigest()[:24], moment(when), text))
    elif s["system"] == "macos-ssh":
        start = datetime.datetime.fromtimestamp(since).strftime("%Y-%m-%d %H:%M:%S")
        for line in lines("log", "show", "--style", "ndjson", "--info", "--start", start, "--predicate", 'process == "sshd" OR process == "sshd-session"'):
            o = as_object(line)
            if o and isinstance(o.get("eventMessage"), str) and moment(o.get("timestamp")):
                out.append((hashlib.sha256(line.encode()).hexdigest()[:24], moment(o["timestamp"]), o["eventMessage"]))
    else:
        log, more, value = {"windows": ("Security", ";Id=4625", "'4625 '+$_.Properties[19].Value"), "windows-ssh": ("OpenSSH/Operational", "", "$_.Message")}[s["system"]]
        for line in lines("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", WIN_EVENTS % (log, int(since * 1000), more, value)):
            o = as_object(line)
            if o:
                out.append((str(o["n"]), o["t"] / 1000, re.sub(r"^sshd(-session)?: ", "", str(o["v"]).strip())))
    return out


def ports_by_netstat(text):
    """Open TCP ports of macOS and Windows; without the names of the programs."""
    found = {}
    for line in text.splitlines():
        p = line.split()
        if len(p) < 4 or not p[0].lower().startswith("tcp") or not re.search(r"\bLISTEN(ING)?\b", line):
            continue
        local, port = re.split(r"[.:](?=\d+$)", p[1] if WINDOWS else p[3], maxsplit=1) if re.search(r"[.:]\d+$", p[1] if WINDOWS else p[3]) else ("", "")
        if port:
            public = not (local.startswith("127.") or local.strip("[]") == "::1")
            found[int(port)] = found.get(int(port), False) or public
    return [{"port": n, "proto": "tcp", "process": "", "public": public} for n, public in sorted(found.items()) if 0 < n < 65536]


def load_elsewhere():
    out = {}
    try:
        if MAC:
            pages = {k: int(v.strip(" .")) for k, _, v in (line.partition(":") for line in run("vm_stat").splitlines()[1:]) if v.strip(" .").isdigit()}
            free, total = sum(pages.get(k, 0) for k in ("Pages free", "Pages inactive", "Pages speculative")), int(run("sysctl", "-n", "hw.memsize")) / int(run("sysctl", "-n", "hw.pagesize"))
            out = {"cpu": round(100 * os.getloadavg()[0] / (os.cpu_count() or 1)), "ram": round(100 * (1 - free / total))}
        else:
            import ctypes

            class Memory(ctypes.Structure):
                _fields_ = [("size", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [(f"n{i}", ctypes.c_ulonglong) for i in range(7)]
            m = Memory(size=ctypes.sizeof(Memory))
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
                out = {"ram": m.load}
    except (OSError, ValueError, ZeroDivisionError, AttributeError):
        pass
    return {k: min(100, max(0, x)) for k, x in out.items()}


# --- the way to Ontagio
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None             # the key must not follow a redirect


class Refused(OSError):
    """Ontagio answered, and said no. word: its reason."""
    def __init__(self, word):
        super().__init__(f"Ontagio said no: {word}")
        self.word = word


def opener(bind):
    if not bind:
        return urllib.request.build_opener(NoRedirect)

    class Inside(urllib.request.HTTPHandler):
        """Through the tunnel only: the connection starts at our tunnel address, which does not exist while the tunnel is down. So
        nothing can leave by another way without encryption."""
        def http_open(self, req):
            return self.do_open(lambda host, **more: http.client.HTTPConnection(host, source_address=(bind, 0), **more), req)
    return urllib.request.build_opener(NoRedirect, Inside, urllib.request.ProxyHandler({}))


def ask(c, path, body=None, key=None, raw=False):
    """One question to Ontagio. c: url, and bind for the tunnel."""
    check_url(c["url"], c.get("bind"))
    headers = {"Content-Type": "application/json", **({"Authorization": "Bearer " + key} if key else {})}
    req = urllib.request.Request(c["url"].rstrip("/") + path, None if body is None else json.dumps(body).encode(), headers)
    try:
        with opener(c.get("bind")).open(req, timeout=15) as r:
            return r.read(8 * 1024 * 1024) if raw else json.load(r)
    except urllib.error.HTTPError as exc:
        try:
            word = str(json.loads(exc.read(2000)).get("error", ""))
        except (ValueError, AttributeError, OSError):
            word = ""
        raise Refused(re.sub(r"[^a-z0-9_]", "", word)[:40] or f"http_{exc.code}") from None


def inside(a):
    """An address that a tunnel may have: one that nobody has on the internet."""
    return bool(address(a)) and any(ipaddress.ip_address(a) in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fd00::/8"))


def check_url(url, bind=None):
    u = urllib.parse.urlsplit(url)
    if u.scheme == "https" or u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1"):
        return
    if u.scheme == "http" and inside(u.hostname) and inside(bind):
        return
    sys.exit("config: url must start with https:// (http only for this same machine, or inside the tunnel with \"bind\")")


# --- commands
WORDS = {"unknown_token": "This command is not valid any more: it was used already, it expired, or a newer one was made. In Ontagio, open the service and ask for a new command.",
         "unknown_agent": "Ontagio does not know this service any more: it was removed, or connected again from another machine.",
         "other_account": "The tunnel of this machine belongs to another account of Ontagio.", "busy": "Ontagio is busy. Try again in a minute."}


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            c = json.load(f)
    except (OSError, ValueError) as exc:
        sys.exit(f"cannot read {path}: {exc}")
    for s in c.get("logs", []):
        if s.get("parser") not in PARSERS:
            sys.exit(f"config: parser must be one of {', '.join(PARSERS)}")
    return c


def state_of(path, c):
    return c.get("state") or os.path.splitext(path)[0] + ".state.local.json"


def write(path, value):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)))          # mode 0600
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(value, f, indent=1)
    if os.path.exists(path) and not WINDOWS:
        st = os.stat(path)
        if os.geteuid() == 0:
            os.chown(tmp, st.st_uid, st.st_gid)
    os.replace(tmp, path)


def enroll(path):
    """Our own key is made here and saved before it is shown to Ontagio, so a lost answer is no problem: the same token with the same
    key may be asked again."""
    c, token = load(path), sys.stdin.readline().strip()
    if not c.get("key"):
        c["key"] = "ont_" + secrets.token_urlsafe(32)
        write(path, c)
    try:
        r = ask(c, "/enroll", {"token": token, "key": c["key"], "version": VERSION, "system": "windows" if WINDOWS else "macos" if MAC else "linux"})
    except Refused as exc:
        sys.exit(WORDS.get(exc.word, str(exc)))
    c["name"] = str(r.get("name", ""))[:60]
    write(path, c)
    print(f"Connected as: {c['name']}")


# --- one code instead of a command. The code tells Ontagio where this device is and carries a one-time secret. Ontagio then calls the port that
# --- the tunnel will use, with one message signed with that secret. Nothing in the message is secret; anybody else gets no answer at all.
CALL = b"ontagio2"
WINDOW = 3 if os.environ.get("ONTAGIO_WINDOW") else None       # install.sh keeps the answers of the window on this file number
WG_KEY = re.compile(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=")


def sign(secret, what, body=b""):
    return hmac.new(secret, what + body, hashlib.sha256).digest()


def once(secret):
    """The one-time token. Both sides make it from the secret, so it is never sent outside the tunnel."""
    return "once_" + base64.urlsafe_b64encode(sign(secret, b"token")).decode().rstrip("=")


def make_code(secret, key, port, addresses, name, kept):
    name = re.sub(r"[^A-Za-z0-9._-]", "-", name)[:60].strip("-.") or "device"
    text = "~".join(("ontagio2", key, str(port), base64.urlsafe_b64encode(secret).decode().rstrip("="), addresses, name, VERSION, kept))
    return text + "~" + hashlib.sha256(text.encode()).hexdigest()[:8]


def read_call(secret, data):
    """What Ontagio says in its call, or None. Every value is checked, because install.sh writes it into files of root."""
    if not data.startswith(CALL) or not len(CALL) + 32 < len(data) <= 1200:
        return None
    body, mark = data[len(CALL):-32], data[-32:]
    if not hmac.compare_digest(mark, sign(secret, b"call", body)):
        return None
    try:
        c = json.loads(body)
        ours, theirs = ipaddress.IPv4Address(c["my"]), ipaddress.IPv4Address(c["ip"])
        numbers = all(type(c[k]) is int for k in ("port", "service")) and 0 < c["port"] < 65536 and 0 < c["service"] < 10**15
        if not (numbers and WG_KEY.fullmatch(c["key"]) and re.fullmatch(r"[0-9a-f]{64}", c["sum"]) and type(c["wazuh"]) is bool and ours.is_private and theirs.is_private and ours != theirs):
            return None
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return None
    return {"ONTAGIO_KEY": c["key"], "ONTAGIO_IP": str(theirs), "MY_IP": str(ours), "URL": f"http://{theirs}:{c['port']}", "SERVICE": str(c["service"]),
            "SUM": c["sum"], "WITH_WAZUH": "yes" if c["wazuh"] else ""}


def wait_for_call(secret, port, seconds, person=None):
    """Listens on the port of the future tunnel until Ontagio calls. Only a signed message is answered.
    person: a file number that ends when the window is closed; then nobody waits any more."""
    listeners = []
    try:
        for family, host in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
            try:
                s = socket.socket(family, socket.SOCK_DGRAM)
                if family == socket.AF_INET6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                s.bind((host, port))
                s.setblocking(False)
                listeners.append(s)
            except OSError:
                if family == socket.AF_INET:
                    raise
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            for s in select.select(listeners + ([person] if person else []), [], [], min(60, max(0, end - time.monotonic())))[0]:
                if s == person:
                    if not os.read(person, 100):
                        sys.exit("The window was closed. This code no longer works.")
                    continue
                try:
                    data, sender = s.recvfrom(2048)
                except OSError:
                    continue
                found = read_call(secret, data)
                if found:
                    for _ in range(3):          # so Ontagio knows at once which address was the right one
                        with contextlib.suppress(OSError):
                            s.sendto(CALL + sign(secret, b"heard", data), sender)
                    return found
        return None
    finally:
        for s in listeners:
            s.close()


def signin():
    """Only with the window: `tailscale up`, and its link goes to the window, which opens the browser. Any answer of the person ends it."""
    p = subprocess.Popen(["tailscale", "up", "--accept-dns=false", "--timeout=10m"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    seen = b""
    while True:
        ready = select.select([p.stdout, WINDOW], [], [])[0]
        if WINDOW in ready:
            left = not os.read(WINDOW, 100)
            p.terminate()
            p.wait()
            sys.exit(2 if left else 1)
        new = os.read(p.stdout.fileno(), 4096)
        if not new:
            sys.exit(1 if p.wait() else 0)
        before, seen = seen, (seen + new)[-8000:]
        link = re.search(rb"https://login\.tailscale\.com/[A-Za-z0-9/_-]+(?=\s)", seen)
        if link and not re.search(rb"https://login\.tailscale\.com/[A-Za-z0-9/_-]+(?=\s)", before):
            print("@@open " + link[0].decode(), flush=True)


def code(port, key, addresses, kept, out):
    """Prints the code, waits for the call, and leaves what it said in the file `out` for install.sh."""
    secret = secrets.token_bytes(32)
    text = make_code(secret, key, int(port), addresses, socket.gethostname(), kept)
    if WINDOW:
        print("@@code " + text, flush=True)
    else:
        print("\n============ YOUR CODE: copy everything between the two lines ============\n\n" + text + "\n\n==========================================================================\n\n"
          "  In Ontagio: Services > Add a service > paste it.\n"
          "  It works once, for 24 hours, while this window is open. Show it to nobody else.\n", flush=True)
    try:
        found = wait_for_call(secret, int(port), 24 * 3600, WINDOW)
    except KeyboardInterrupt:
        sys.exit("\nStopped. This code no longer works. For a new one: sudo ontagio-agent code")
    if not found:
        sys.exit("The code has expired. For a new one: sudo ontagio-agent code")
    with open(out, "w", encoding="utf-8") as f:
        f.write("".join(f"{k}='{v}'\n" for k, v in {**found, "TOKEN": once(secret)}.items()))


def test(path):
    c = load(path)
    try:
        ask(c, "/ingest", {"version": VERSION, "events": [{"uid": "test:" + secrets.token_hex(12), "kind": "test.event", "service": "test", "ts": time.time()}]}, c.get("key", ""))
    except Refused as exc:
        sys.exit(WORDS.get(exc.word, str(exc)))
    except OSError as exc:
        sys.exit(f"Ontagio does not answer: {exc}")
    print("The test event arrived in Ontagio.")


def status(path):
    c = load(path)
    try:
        with open(state_of(path, c), encoding="utf-8") as f:
            state = json.load(f)
    except (OSError, ValueError):
        state = {}
    lost, sent = state.get("lost") or {}, state.get("sent_at")
    ago = "never" if not sent else f"{int(time.time() - sent)} seconds ago"
    print(f"{c.get('name') or 'not connected yet'}\n  last message to Ontagio: {ago}\n  events waiting: {len(state.get('queue', []))}"
          f"\n  events lost: {lost.get('events', 0)}, gaps in logs: {lost.get('gaps', 0)}")
    for s in c.get("logs", []):
        print(f"  reads: {name_of(s)}" + ("   CANNOT BE READ" if name_of(s) in state.get("unread", {}) else ""))
    fresh = sent and time.time() - sent < max(90, 4 * c.get("every_seconds", 15))
    if state.get("refused") == "unknown_agent":
        fresh = False
        print("  REMOVED IN ONTAGIO. This service was removed or connected anew there. To take it off this machine too: ontagio-agent uninstall NUMBER")
    elif not fresh:
        print("  ONTAGIO DOES NOT ANSWER NOW. Your programs do not notice; the events wait here and go out when it is back.")
    sys.exit(0 if fresh else 1)


def main():
    if len(sys.argv) == 7 and sys.argv[1] == "code":
        os.umask(0o077)
        return code(*sys.argv[2:])
    if sys.argv[1:] == ["signin"] and WINDOW:
        return signin()
    if len(sys.argv) != 3 or sys.argv[1] not in ("run", "show", "test", "status", "enroll"):
        sys.exit(__doc__)
    command, path = sys.argv[1:]
    os.umask(0o077)
    if command in ("test", "status", "enroll"):
        return {"test": test, "status": status, "enroll": enroll}[command](path)
    config = load(path)
    if command == "show":
        a = Agent(config, os.devnull + ".none")
        a.load()
        time.sleep(0.5)
        print(json.dumps(a.message(), indent=1, ensure_ascii=False))
        return
    check_url(config["url"], config.get("bind"))
    if not config.get("key"):
        sys.exit("config: there is no key yet. Run the command from Ontagio again.")
    Agent(config, state_of(path, config)).forever()


if __name__ == "__main__":
    main()
