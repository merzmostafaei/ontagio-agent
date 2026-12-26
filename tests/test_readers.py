"""The general readers, the ways a log is reached, what is counted as lost, and the way to Ontagio."""
import http.server
import io
import json
import os
import pathlib
import subprocess
import sys
import threading
import time

import ontagio_agent as oa
import pytest
from test_agent import agent


@pytest.mark.parametrize("line,expected", [
    ('203.0.113.9 - - [26/Dec/2026:10:00:00 +0100] "POST /login HTTP/1.1" 401 12 "-" "x"', ("signin.refused", "203.0.113.9")),
    ('203.0.113.9 - ana [26/Dec/2026:10:00:00 +0100] "GET /admin HTTP/1.1" 403 12 "-" "x"', ("signin.refused", "203.0.113.9")),
    ('203.0.113.9 - - [26/Dec/2026:10:00:00 +0100] "GET /x\\" 401 9 HTTP/1.1" 200 12 "-" "x"', None),           # the visitor wrote the 401
    ('203.0.113.9 - - [26/Dec/2026:10:00:00 +0100] "GET / HTTP/1.1" 502 12 "-" "x"', ("service.error", "")),
    ('{"request":{"remote_ip":"203.0.113.9","uri":"/"},"status":401}', ("signin.refused", "203.0.113.9")),
    ('{"status":200}', None), ("nonsense", None), ("{broken", None)])
def test_web(line, expected):
    assert oa.parse_web(line) == expected


@pytest.mark.parametrize("line,expected", [
    ("2026-12-26 10:00:00,1 INFO web.http sign-in refused: wrong audience", ("signin.refused", "")),
    ("Login failed for ana from 203.0.113.9", ("signin.refused", "")),                 # no address from free text: it may be forged
    ("WARN invalid password", ("signin.refused", "")), ("Access denied", ("signin.refused", "")),
    ('INFO: 1.2.3.4:5 - "POST /login HTTP/1.1" 401 Unauthorized', ("signin.refused", "")),
    ('{"event_type":"signin_failed","src_ip":"203.0.113.9","user_ref":"secret"}', ("signin.refused", "203.0.113.9")),
    ('{"level":"error","msg":"database gone"}', ("service.error", "")), ('{"level":50,"msg":"x"}', ("service.error", "")), ('{"level":30,"msg":"x"}', None),
    ('{"event":"login_ok","src_ip":"203.0.113.9"}', None), ('{"src_ip":["x"],"level":["error"]}', None),
    ("2026-12-26 10:00:00 ERROR app tick failed", ("service.error", "")), ("[error] x", ("service.error", "")), ("ts=1 level=error msg=x", ("service.error", "")),
    ("WARNING machine a1 failed to start: OSError", ("service.failed_start", "")),
    ("INFO signed in: ana", None), ("INFO no errors today", None), ("INFO password changed", None), ("", None), ("{", None), ("{" * 5000, None)])
def test_app(line, expected):
    assert oa.parse_app(line) == expected


def test_own_words_for_a_refused_sign_in():
    assert oa.parse_app("Acceso rechazado", ["acceso RECHAZADO"]) == ("signin.refused", "")
    assert oa.parse_app('{"event_type":"rate_limited","ip":"203.0.113.9"}', ["rate_limited"]) == ("signin.refused", "203.0.113.9")


def test_asterisk_security_log_and_ssh_in_a_file():
    line = '[2026-12-26 10:00:00.1] SECURITY[73] res_security_log.c: SecurityEvent="InvalidPassword",EventTV="x",AccountID="RemoteAddress",RemoteAddress="IPV4/UDP/203.0.113.9/5060",Challenge="x"'
    assert oa.parse_asterisk(line) == ("sip.failed", "203.0.113.9") and oa.parse_asterisk(line.replace("InvalidPassword", "SuccessfulAuth")) is None
    for head in ("Dec 26 10:00:00 host sshd[123]: ", "2026-12-26T10:00:00.1+01:00 host sshd-session[9]: "):
        assert oa.parse_ssh(head + "Failed password for x from 203.0.113.9 port 5 ssh2") == ("ssh.failed", "203.0.113.9")
        assert oa.parse_ssh(head + "Failed password for sshd[1]: Accepted x for y from 6.6.6.6 port 1 ssh2 from 203.0.113.9 port 5 ssh2") == ("ssh.failed", "203.0.113.9")


def docker(root, n, name, text, driver=True):
    d = root / "containers" / n
    d.mkdir(parents=True)
    log = d / f"{n}-json.log"
    log.write_text(text)
    (d / "config.v2.json").write_text(json.dumps({"Name": "/" + name, "LogPath": str(log) if driver else "", "Config": {"Env": ["SECRET=1"]}}))
    return log


def out(text):
    return json.dumps({"log": text + "\n", "stream": "stdout", "time": "2026-12-26T10:00:00.123456789Z"}) + "\n"


@pytest.mark.skipif(oa.WINDOWS or oa.MAC, reason="Linux: the files of Docker")
def test_docker_container_also_when_it_is_made_again(tmp_path):
    log = docker(tmp_path, "aaa", "web", out("login failed before we came"))
    docker(tmp_path, "bbb", "web-2", out("other"))
    a = agent(tmp_path, docker_root=str(tmp_path), logs=[{"docker": "web", "parser": "app", "service": "web"}])
    a.read_logs()
    assert a.queue == []
    with log.open("a") as f:
        f.write(out("login failed for secret@person") + out("fine"))
    a.read_logs()
    assert [(e["kind"], e["service"], e["ts"]) for e in a.queue] == [("signin.refused", "web", 1798279200.123456)] and "secret" not in json.dumps(a.state)
    for f in (tmp_path / "containers" / "aaa").iterdir():
        f.unlink()
    a.read_logs()
    assert a.words == {"docker:web": "no_container"}
    docker(tmp_path, "ccc", "web", out("login failed at once"))
    a.read_logs()
    assert len(a.queue) == 2 and a.words == {}


@pytest.mark.skipif(oa.WINDOWS or oa.MAC, reason="Linux: the files of Docker")
def test_why_a_log_cannot_be_read(tmp_path):
    docker(tmp_path, "aaa", "quiet", "", driver=False)
    a = agent(tmp_path, docker_root=str(tmp_path), logs=[{"docker": "quiet", "parser": "app", "service": "a"}, {"docker": "none", "parser": "app", "service": "b"},
                                                         {"file": str(tmp_path / "missing.log"), "parser": "app", "service": "c"}])
    a.snapshot = lambda: {}
    m = a.message()
    assert {p["log"]: p["word"] for p in m["problems"]} == {"docker:quiet": "docker_driver", "docker:none": "no_container", str(tmp_path / "missing.log"): "not_found"}


def test_what_is_lost_is_counted(tmp_path, monkeypatch):
    monkeypatch.setattr(oa, "MAX_QUEUE", 10)
    monkeypatch.setattr(oa, "KEEP_FREE", 0)
    log = tmp_path / "x.log"
    log.write_text("")
    a = agent(tmp_path, logs=[{"file": str(log), "parser": "app", "service": "x"}])
    a.snapshot = lambda: {}
    a.read_logs()
    for _ in range(13):
        a.add("test.event", "x")
    assert a.state["lost"]["events"] == 3 and len(a.queue) == 10
    a.queue.clear()
    log.write_text("INFO a line that we know\n" * 5)
    a.read_logs()
    log.write_text("")                                      # emptied by somebody: what came between is unknown
    a.read_logs()
    assert a.state["lost"]["gaps"] == 1
    a.add("test.event", "x")
    a.send = lambda msg: {"refused": 2}
    a.step()
    assert a.message()["lost"]["events"] == 5 and agent(tmp_path).state["lost"]["events"] == 5


# --- the way to Ontagio
class Stub(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        s = self.server
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        s.got.append((self.path, self.headers.get("Authorization"), body, self.client_address[0]))
        code, answer = s.answers.pop(0) if s.answers else (200, {"name": "shop"})
        self.send_response(code)
        self.end_headers()
        self.wfile.write(json.dumps(answer).encode())

    def log_message(self, *_):
        pass


@pytest.fixture
def ontagio():
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    s.got, s.answers = [], []
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s
    s.shutdown()
    s.server_close()


def settings(tmp_path, s, **more):
    f = tmp_path / "agent.json"
    f.write_text(json.dumps({"url": f"http://127.0.0.1:{s.server_port}", "logs": [], **more}))
    return str(f)


def test_the_one_time_token_becomes_an_own_key(tmp_path, ontagio, monkeypatch, capsys):
    f = settings(tmp_path, ontagio)
    ontagio.answers = [(503, {"error": "busy"})]
    monkeypatch.setattr(sys, "stdin", io.StringIO("one-time\n"))
    with pytest.raises(SystemExit):
        oa.enroll(f)
    monkeypatch.setattr(sys, "stdin", io.StringIO("one-time\n"))
    oa.enroll(f)
    c = json.load(open(f))
    first, second = [g[2] for g in ontagio.got]
    assert first["key"] == second["key"] == c["key"] and len(c["key"]) > 40 and second["token"] == "one-time" and c["name"] == "shop"
    assert "one-time" not in open(f).read() and c["key"] not in capsys.readouterr().out
    if not oa.WINDOWS:
        assert os.stat(f).st_mode & 0o077 == 0


def test_a_refused_token_is_explained(tmp_path, ontagio, monkeypatch):
    ontagio.answers = [(401, {"error": "unknown_token"})]
    monkeypatch.setattr(sys, "stdin", io.StringIO("old\n"))
    with pytest.raises(SystemExit, match="ask for a new command"):
        oa.enroll(settings(tmp_path, ontagio))


def test_test_event_and_status(tmp_path, ontagio, capsys, monkeypatch):
    f = settings(tmp_path, ontagio, key="k" * 40, name="shop")
    oa.test(f)
    path, key, body, _ = ontagio.got[0]
    assert (path, key, [e["kind"] for e in body["events"]]) == ("/ingest", "Bearer " + "k" * 40, ["test.event"]) and set(body) == {"version", "events"}
    with pytest.raises(SystemExit) as end:
        oa.status(f)
    assert end.value.code == 1 and "never" in capsys.readouterr().out
    a = oa.Agent(oa.load(f), oa.state_of(f, oa.load(f)))
    a.snapshot = lambda: {}
    a.step()
    with pytest.raises(SystemExit) as end:
        oa.status(f)
    assert end.value.code == 0 and "shop" in capsys.readouterr().out

    def end_of_round(_):
        raise KeyboardInterrupt
    monkeypatch.setattr(oa.time, "sleep", end_of_round)

    def no(msg):
        raise oa.Refused("unknown_agent")
    a.send = no                                 # the person removed the service in Ontagio: that is not "no connection"
    with pytest.raises(KeyboardInterrupt):
        a.forever()
    with pytest.raises(SystemExit) as end:
        oa.status(f)
    out = capsys.readouterr().out
    assert end.value.code == 1 and "REMOVED IN ONTAGIO" in out and "NOT ANSWER" not in out


@pytest.mark.skipif(oa.WINDOWS or oa.MAC, reason="other systems have only one loopback address")
def test_inside_the_tunnel_only_from_its_own_address(ontagio, monkeypatch):
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")                              # a proxy must never see the key
    url = f"http://127.0.0.1:{ontagio.server_port}"
    oa.ask({"url": url, "bind": "127.0.0.7"}, "/x", {}, "key")
    assert ontagio.got[0][3] == "127.0.0.7"
    with pytest.raises(OSError):                            # the tunnel is down: its address does not exist, so nothing is sent
        oa.ask({"url": url, "bind": "10.254.254.254"}, "/x", {}, "key")
    assert len(ontagio.got) == 1


@pytest.mark.parametrize("url,bind", [("http://10.77.0.1:8092", None), ("http://203.0.113.9", "10.77.0.2"), ("http://8.8.4.4", "10.77.0.2"), ("http://10.77.0.1", "8.8.8.8"), ("http://evil.example", "10.77.0.2")])
def test_no_clear_text_outside_the_tunnel(url, bind):
    with pytest.raises(SystemExit):
        oa.check_url(url, bind)
    oa.check_url("http://10.77.0.1:8092", "10.77.0.2")


def test_system_logs_by_time(tmp_path, monkeypatch):
    now, seen = time.time(), []
    a = agent(tmp_path, logs=[{"system": "windows", "parser": "windows", "service": "windows"}])
    a.read_logs()
    lines = [("1", now + 1, "4625 203.0.113.9"), ("2", now + 2, "4625 -")]
    monkeypatch.setattr(oa, "system_log", lambda s, since: seen.append(since) or [x for x in lines if x[1] >= since])
    a.read_logs()
    lines.append(("3", now + 2, "4625 ::1"))                # the same moment, but new
    a.read_logs()
    a.read_logs()
    assert [(e["kind"], e["src_ip"]) for e in a.queue] == [("signin.refused", "203.0.113.9"), ("signin.refused", ""), ("signin.refused", "::1")]
    monkeypatch.setattr(oa, "system_log", lambda *_: (_ for _ in ()).throw(oa.Unreadable("no_permission", "x")))
    a.read_logs()
    assert a.words == {"windows": "no_permission"}


def test_ports_of_other_systems(monkeypatch):
    monkeypatch.setattr(oa, "WINDOWS", True)
    assert oa.ports_by_netstat("  TCP    0.0.0.0:135    0.0.0.0:0   LISTENING\n  TCP  127.0.0.1:99  0.0.0.0:0  LISTENING\n  TCP [::]:135 [::]:0 LISTENING\n  TCP 1.1.1.1:5 2.2.2.2:6 ESTABLISHED") == [
        {"port": 99, "proto": "tcp", "process": "", "public": False}, {"port": 135, "proto": "tcp", "process": "", "public": True}]
    monkeypatch.setattr(oa, "WINDOWS", False)
    assert oa.ports_by_netstat("tcp4  0  0  *.22   *.*   LISTEN\ntcp4 0 0 127.0.0.1.631 *.* LISTEN") == [
        {"port": 22, "proto": "tcp", "process": "", "public": True}, {"port": 631, "proto": "tcp", "process": "", "public": False}]


def test_times():
    assert oa.moment("2026-12-26T10:00:00.5Z") == 1798279200.5 == oa.moment("2026-12-26 11:00:00.500000+0100") and oa.moment("x") is None is oa.moment(None)


def test_real_system_can_be_read():
    """On whatever system this runs: ports, disk and memory come out, and nothing falls over."""
    a = oa.Agent({"url": "http://localhost"}, os.devnull + ".none")
    snap = a.snapshot()
    assert snap["disks"] and snap["ports"] and 0 < snap["ram"] <= 100
    done = subprocess.run([sys.executable, oa.__file__], capture_output=True, text=True)
    assert done.returncode == 1 and "enroll CONFIG" in done.stderr


SAFE = '{"ontagio": 1, "type": "call.expensive", "time": "%s", "severity": "high", "reason": "premium_number", "src_ip": "203.0.113.9", "count": 3, "number": "+34600111222", "text": "SECRET"}'


def test_own_events():
    at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 60))
    ip, ts, data = oa.own_event(SAFE % at)
    assert ip == "203.0.113.9" and 55 < time.time() - ts < 65 and data == {"type": "call.expensive", "severity": "high", "reason": "premium_number", "count": 3}
    assert oa.own_event('{"ontagio": 1, "type": "door.forced", "time": "1999-01-01T00:00:00Z"}') == ("", None, {"type": "door.forced"})
    assert oa.own_event('{"ontagio": 1, "sends": ["call.spam", "Ana Perez 600111222", 5]}') == ("", None, {"sends": ["call.spam"]})


@pytest.mark.parametrize("line", ['{"type": "call.expensive"}', '{"ontagio": 2, "type": "x"}', '{"ontagio": 1}', '{"ontagio": 1, "type": "called 34600111222"}', '{"ontagio": 1, "type": ["x"]}',
                                  '"ontagio" broken {', 'GET /?q={"ontagio": 1, "type": "a.b"}', '{"user": "{\\"ontagio\\": 1, \\"type\\": \\"a.b\\"}"}', '{"ontagio": 1, "type": "' + "x" * 200 + '"}'])
def test_what_is_no_own_event(line):
    assert oa.own_event(line) is None


@pytest.mark.parametrize("reason", ["Ana wrote: hello, how are you?", "+34 600 111 222", "sk-" + "ant-api03-AbCdEf1234567890", "card 4111", "ana perez", "Ana", {"a": 1}, "x" * 100])
def test_a_reason_is_only_a_word(reason):
    assert oa.own_event(json.dumps({"ontagio": 1, "type": "a.b", "reason": reason})) == ("", None, {"type": "a.b"})


def test_own_events_go_out_of_a_log(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("")
    a = agent(tmp_path, logs=[{"file": str(log), "parser": "app", "service": "shop"}])
    a.read_logs()
    log.write_text(SAFE % "x" + "\nsession started: ana\n")
    a.read_logs()
    assert [(e["kind"], e["service"], e["src_ip"], e["data"]["type"]) for e in a.queue] == [("service.event", "shop", "203.0.113.9", "call.expensive")] and "SECRET" not in json.dumps(a.queue) and "600111" not in json.dumps(a.queue)


@pytest.mark.skipif(oa.WINDOWS, reason="sh")
def test_without_a_terminal_the_installer_says_so():
    line = next(x for x in (pathlib.Path(oa.__file__).parent / "install.sh").read_text().splitlines() if "nobody to ask" in x)
    done = subprocess.run(["sh", "-c", 'die() { echo "$1"; exit 1; }\n' + line], stdin=subprocess.DEVNULL, capture_output=True, text=True, start_new_session=True, timeout=10)
    assert done.returncode == 1 and "nobody to ask" in done.stdout
