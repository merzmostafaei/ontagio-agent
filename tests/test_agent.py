import json
import os
import subprocess
import sys
import time
from pathlib import Path

import ontagio_agent as oa
import pytest


@pytest.mark.parametrize("line,expected", [
    ("Failed password for root from 203.0.113.9 port 51122 ssh2", ("ssh.failed", "203.0.113.9")),
    ("Failed password for invalid user a from 6.6.6.6 port 1 ssh2 from 203.0.113.9 port 51122 ssh2", ("ssh.failed", "203.0.113.9")),
    ("Connection closed by authenticating user root 203.0.113.9 port 4040 [preauth]", ("ssh.failed", "203.0.113.9")),
    ("Connection closed by invalid user  203.0.113.9 port 4040 [preauth]", ("ssh.failed", "203.0.113.9")),
    ("Accepted publickey for ubuntu from 2001:db8::5 port 5022 ssh2: ED25519 SHA256:abc", ("ssh.accepted", "2001:db8::5")),
    ("Server listening on 0.0.0.0 port 22.", None),
])
def test_ssh(line, expected):
    assert oa.parse_ssh(line) == expected


def test_asterisk():
    line = "NOTICE[1] res_pjsip/pjsip_distributor.c: Request 'REGISTER' from '<sip:100@h>' failed for '198.51.100.23:5071' (callid: x) - No matching endpoint found"
    assert oa.parse_asterisk(line) == ("sip.failed", "198.51.100.23")
    assert oa.parse_asterisk(line.replace("<sip:100@h>", "failed for '6.6.6.6:1' (callid: ")) == ("sip.failed", "")
    assert oa.parse_asterisk("VERBOSE[1] pbx.c: Executing") is None


def agent(tmp_path, **config):
    return oa.Agent({"url": "http://localhost", "token": "t", "services": [], **config}, str(tmp_path / "state.json"))


def test_file_from_its_end_with_rotation_and_no_private_text(tmp_path):
    log = tmp_path / "app.log"
    line = "2026-12-24 20:00:00,1 INFO web.http sign-in refused: secret@person\n"
    log.write_text(line)
    a = agent(tmp_path, logs=[{"file": str(log), "parser": "app", "service": "app"}])
    a.read_logs()
    assert a.queue == []
    with log.open("a") as f:
        f.write(line + line + line[:20])
    a.read_logs()
    assert len(a.queue) == 2 and "secret" not in json.dumps(a.queue) and a.queue[0]["uid"] != a.queue[1]["uid"]
    with log.open("a") as f:
        f.write(line[20:])
    a.read_logs()
    assert len(a.queue) == 3
    os.rename(log, tmp_path / "old")
    log.write_text(line)
    a.read_logs()
    assert len(a.queue) == 4


def test_events_wait_while_the_server_is_away(tmp_path):
    a = agent(tmp_path)
    a.ports, a.snapshot = (lambda: []), (lambda: {})
    a.add("signin.refused", "app")

    def fail(msg):
        raise OSError("away")
    a.send = fail
    with pytest.raises(OSError):
        a.step()
    b = agent(tmp_path)
    b.snapshot, got = (lambda: {}), []
    b.send = got.append
    b.step()
    assert len(got[0]["events"]) == 1 and b.queue == [] and agent(tmp_path).queue == []


def test_new_ports(tmp_path):
    a = agent(tmp_path)
    p = [{"port": 22, "proto": "tcp", "process": "sshd", "public": True}]
    a.check_ports(p)
    assert a.queue == []
    a.check_ports(p + [{"port": 4444, "proto": "tcp", "process": "nc", "public": True},
                       {"port": 9, "proto": "tcp", "process": "x", "public": False}, {"port": 40000, "proto": "udp", "process": "x", "public": True}])
    a.check_ports(p)
    assert [e["data"]["port"] for e in a.queue] == [4444]


def test_only_https_away_from_this_machine():
    oa.check_url("https://ontagio.example")
    oa.check_url("http://localhost:8090")
    for bad in ("http://ontagio.example", "http://localhost.evil.example", "ftp://x"):
        with pytest.raises(SystemExit):
            oa.check_url(bad)


# --- long and broken logs
JOURNALCTL = '''#!{python}
"""Stands in for journalctl. Entries are numbers 1..total; the cursor is the number."""
import json, os, sys, time
args = sys.argv[1:]
assert args[0] == "-u"
own = {conf!r} + "-" + args[1]
mode, total = open(own if os.path.exists(own) else {conf!r}).read().split()
total = int(total)
after = int(args[args.index("--after-cursor") + 1][1:]) if "--after-cursor" in args else total - 1
def entry(i):
    sys.stdout.write(json.dumps({{"__CURSOR": f"c{{i}}", "__REALTIME_TIMESTAMP": str((1700000000 + i) * 10**6),
                                 "MESSAGE": f"Failed password for secret{{i}} from 203.0.113.9 port 1 ssh2", "PAD": "x" * 300}}) + "\\n")
if mode == "hangs":
    time.sleep(60)
if mode == "denied":
    sys.exit("No journal files were opened due to insufficient permissions.")
for i in range(after + 1, total + 1):
    if mode == "slow" and i > after + 3:
        sys.stdout.flush(); time.sleep(60)
    if mode == "dies" and i > after + 1500:
        sys.stdout.write('{{"__CURSOR": "c9'); sys.stdout.flush(); os.kill(os.getpid(), 9)
    if mode == "broken" and i % 2:
        sys.stdout.write(["\\x00\\xff not json", "[]", "17", '{{"__CURSOR": "c1"}}', "", '{{"__CURSOR": 5, "__REALTIME_TIMESTAMP": "x"}}'][i // 2 % 6] + "\\n")
    if mode == "rubbish":
        sys.stdout.write("rubbish\\n"); continue
    if mode == "endless" and i == after + 2:
        for _ in range(100): sys.stdout.write("y" * 100000)
        sys.stdout.write("\\n")
    entry(i)
'''


@pytest.fixture
def journal(tmp_path, monkeypatch):
    """journal(mode, total): what the false journalctl does from now on."""
    (tmp_path / "bin").mkdir()
    program, conf = tmp_path / "bin/journalctl", tmp_path / "mode"
    program.write_text(JOURNALCTL.format(python=sys.executable, conf=str(conf)))
    program.chmod(0o755)
    monkeypatch.setenv("PATH", f"{program.parent}:{os.environ['PATH']}")
    monkeypatch.setattr(oa, "SECONDS", 2)

    def set_(mode, total, unit=""):
        (tmp_path / f"mode-{unit}" if unit else conf).write_text(f"{mode} {total}")
    set_("good", 1)
    return set_


def reader(tmp_path, accept=True, **config):
    a = agent(tmp_path, **{"logs": [{"journal": "ssh.service", "parser": "ssh", "service": "ssh"}], **config})
    a.snapshot, a.got = (lambda: {}), []

    def send(msg):
        if not accept:
            raise OSError("away")
        a.got += msg["events"]
    a.send = send
    return a


def seconds_of(events):
    return [int(e["ts"]) - 1700000000 for e in events if e["kind"] == "ssh.failed"]


def test_a_long_backlog_comes_in_parts_and_complete(tmp_path, journal):
    a = reader(tmp_path)
    a.step()                                                # the first time: only what comes from now on
    journal("good", 12001)
    rounds = 0
    while a.more or not rounds:
        a.step()
        rounds += 1
        assert len(a.state["queue"]) == 0
    assert rounds == 3 and seconds_of(a.got) == list(range(2, 12002)) and len({e["uid"] for e in a.got}) == 12000 and "secret" not in json.dumps(a.got)
    a.step()
    assert len(a.got) == 12000 and not a.more


def test_the_server_is_away_during_a_backlog(tmp_path, journal):
    """Nothing is thrown away and nothing skipped: when the queue is full, the rest waits in the journal. Also after a restart of the agent."""
    reader(tmp_path).step()
    journal("good", 9001)
    for _ in range(3):
        a = reader(tmp_path, accept=False)
        with pytest.raises(OSError):
            a.step()
    assert len(a.queue) <= oa.MAX_QUEUE - oa.KEEP_FREE
    b = reader(tmp_path)
    b.step()
    while b.more:
        b.step()
    assert seconds_of(b.got) == list(range(2, 9002))


def test_no_full_pause_while_there_is_more(tmp_path, monkeypatch):
    a, pauses = agent(tmp_path), []

    def step():
        a.more = len(pauses) < 2
        if len(pauses) == 4:
            a.more = True
            raise OSError("away")

    def sleep(n):
        pauses.append(n)
        if len(pauses) == 5:
            raise KeyboardInterrupt
    a.step = step
    monkeypatch.setattr(oa.time, "sleep", sleep)
    with pytest.raises(KeyboardInterrupt):
        a.forever()
    assert pauses == [1, 1, 15, 15, 15]


@pytest.mark.parametrize("mode,total", [("slow", 11), ("dies", 4000), ("broken", 3000), ("endless", 100)])
def test_a_journal_that_makes_trouble_still_gets_through(tmp_path, journal, mode, total):
    a = reader(tmp_path)
    a.step()
    journal(mode, total)
    a.step()
    rounds = 1
    while a.more:
        a.step()
        rounds += 1
        assert rounds < 9
    assert seconds_of(a.got) == list(range(2, total + 1)) and {e["kind"] for e in a.got} == {"ssh.failed"}


@pytest.mark.parametrize("mode,words", [("hangs", "did not finish in 2 seconds"), ("denied", "insufficient permissions"), ("rubbish", "not a journal entry")])
def test_a_journal_that_cannot_be_read_is_not_silent(tmp_path, journal, monkeypatch, capfd, mode, words):
    if mode == "hangs":
        monkeypatch.setattr(oa, "SECONDS", .5)
        words = "did not finish in 0.5 seconds"
    a = reader(tmp_path)
    a.step()
    position = dict(a.state["cursors"])
    journal(mode, 50)
    for n in range(5):
        a.step()
        assert not a.more and a.state["cursors"] == position and [(e["kind"], e["service"]) for e in a.got] == [("service.down", "log: ssh")] * (n >= 2)
        if n == 2:
            again = reader(tmp_path)                        # a restart does not report it a second time
            again.got, a = a.got, again
    out = capfd.readouterr().err
    assert words in out and out.count("cannot read ssh.service") == 2 and "secret" not in out
    journal("good", 50)
    a.step()
    assert [e["kind"] for e in a.got if e["kind"] != "ssh.failed"] == ["service.down", "service.up"] and seconds_of(a.got) == list(range(2, 51)) and "again" in capfd.readouterr().err


def test_no_journalctl_at_all(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PATH", str(tmp_path))
    a = reader(tmp_path)
    a.step()
    assert "cannot read ssh.service" in capsys.readouterr().err and a.got == []


LINE = "2026-12-24 20:00:00,1 INFO web.http sign-in refused: secret@person\n"


def test_a_long_file_with_a_rotation(tmp_path):
    log = tmp_path / "app.log"
    log.write_text("")
    a = reader(tmp_path, logs=[{"file": str(log), "parser": "app", "service": "app"}])
    a.step()
    log.write_text(LINE * 7000 + "half a line")
    a.step()
    assert len(a.got) == a.room() and a.more
    os.rename(log, tmp_path / "app.log.1")
    log.write_text(LINE * 6000)
    rounds = 1
    while a.more:
        a.step()
        rounds += 1
    assert len(a.got) == len({e["uid"] for e in a.got}) == 13000 and rounds == 3
    log.write_text(LINE * 2)                                # emptied and written again
    a.step()
    assert len(a.got) == 13002


def test_a_file_that_cannot_be_read(tmp_path, capsys):
    log = tmp_path / "app.log"
    a = reader(tmp_path, logs=[{"file": str(log), "parser": "app", "service": "app"}])
    for _ in range(4):
        a.step()
    assert [(e["kind"], e["service"]) for e in a.got] == [("service.down", "log: app")] and capsys.readouterr().err.count("cannot read") == 1
    log.write_text(LINE)
    a.step()
    assert a.got[-1]["kind"] == "service.up"


def test_memory_stays_small(tmp_path, journal):
    """100,000 waiting lines; the unit allows 300 MB. In a process of its own, so that only the agent is measured."""
    reader(tmp_path).step()
    journal("good", 100001)
    code = """
import resource, sys
sys.path.insert(0, sys.argv[1])
import ontagio_agent as oa
a = oa.Agent({"logs": [{"journal": "ssh.service", "parser": "ssh", "service": "ssh"}]}, sys.argv[2])
a.snapshot, n = (lambda: {}), []
a.send = lambda m: n.append(len(m["events"]))
a.step()
while a.more:
    a.step()
print(sum(n), resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024)
"""
    done = subprocess.run([sys.executable, "-c", code, os.path.dirname(oa.__file__), str(tmp_path / "state.json")], capture_output=True, text=True, timeout=60)
    n, mb = map(int, done.stdout.split())
    assert n == 100000 and mb < 100, done.stderr


SIP = "NOTICE[1] res_pjsip/pjsip_distributor.c: Request 'REGISTER' from '<sip:100@h>' failed for '198.51.100.23:5071' (callid: x) - No matching endpoint found\n"


@pytest.mark.parametrize("order", [("sip", "ssh"), ("ssh", "sip"), ("sip", "ssh", "app"), ("app", "sip", "ssh"), ("ssh", "app", "sip"), ("sip", "sip2", "ssh")])
def test_a_flood_in_one_log_hides_no_other(tmp_path, journal, order):
    """More new lines in every round than a round can read; and in the journal of ssh and in a small file one line each."""
    files = {n: tmp_path / f"{n}.log" for n in order if n != "ssh"}
    for f in files.values():
        f.write_text("")
    logs = [{"journal": "ssh.service", "parser": "ssh", "service": "ssh"} if n == "ssh" else {"file": str(files[n]), "parser": "app" if n == "app" else "asterisk", "service": n} for n in order]
    a = reader(tmp_path, logs=logs)
    a.step()

    def flood():
        for n, f in files.items():
            if n != "app":
                with f.open("a") as out:
                    out.write(SIP * 4600)
    for turn in range(1, 5):                                # whichever log this round begins with
        flood()
        journal("good", 1 + turn)
        if "app" in files:
            with files["app"].open("a") as out:
                out.write(LINE)
        a.step()
        kinds = [e["kind"] for e in a.got]
        assert a.more and kinds.count("ssh.failed") == turn and kinds.count("signin.refused") == turn * ("app" in files) and kinds.count("sip.failed") > turn * 1000
    while a.more:
        a.step()
    assert [e["kind"] for e in a.got].count("sip.failed") == 4 * 4600 * len([n for n in files if n != "app"]) and len({e["uid"] for e in a.got}) == len(a.got)


def test_the_server_is_away_during_a_flood(tmp_path, journal):
    log = tmp_path / "sip.log"
    log.write_text("")
    a = reader(tmp_path, logs=[{"file": str(log), "parser": "asterisk", "service": "asterisk"}, {"journal": "ssh.service", "parser": "ssh", "service": "ssh"}])
    a.step()
    send, a.send = a.send, lambda msg: (_ for _ in ()).throw(OSError("away"))
    log.write_text(SIP * 20000)
    for n in range(2, 9):
        journal("good", n)
        with pytest.raises(OSError):
            a.step()
    assert len(a.queue) == oa.MAX_QUEUE - oa.KEEP_FREE
    a.send = send
    a.step()
    a.step()
    assert seconds_of(a.got) == list(range(2, 9))


def test_a_flood_alone_uses_the_whole_round(tmp_path, journal):
    """In every second round the quiet log comes first and leaves its share."""
    log = tmp_path / "sip.log"
    log.write_text("")
    a = reader(tmp_path, logs=[{"file": str(log), "parser": "asterisk", "service": "asterisk"}, {"journal": "ssh.service", "parser": "ssh", "service": "ssh"}])
    a.step()
    log.write_text(SIP * 30000)
    a.step()
    a.step()
    assert len(a.got) == 4500 + 2250


def test_the_bytes_of_a_round_are_shared(tmp_path, monkeypatch):
    monkeypatch.setattr(oa, "MAX_READ", 40000)
    names = ("a", "b", "c")
    for n in names:
        (tmp_path / n).write_text("")
    a = reader(tmp_path, logs=[{"file": str(tmp_path / n), "parser": "app", "service": n} for n in names])
    a.step()
    long = LINE[:-1] + " " + "x" * 20000 + "\n"             # longer than the share, and still one line
    (tmp_path / "a").write_text(LINE * 3000)
    (tmp_path / "b").write_text(long * 3 + "half a line " * 1500)
    (tmp_path / "c").write_text(LINE)
    a.step()
    assert {e["service"] for e in a.got} == set(names) and len(a.got) < 1000
    rounds = 0
    while a.more:
        a.step()
        rounds += 1
        assert rounds < 30
    assert [len([e for e in a.got if e["service"] == n]) for n in names] == [3000, 3, 1]


def test_slow_journals_share_the_time(tmp_path, journal, monkeypatch):
    """Three that hang and a good one: a round ends in time, the good one arrives, and the three are reported, but only after their full time."""
    monkeypatch.setattr(oa, "SECONDS", .8)
    monkeypatch.setattr(oa, "ROUND_SECONDS", 1.6)
    units = [f"u{i}.service" for i in range(4)]
    a = reader(tmp_path, logs=[{"journal": u, "parser": "ssh", "service": u} for u in units])
    a.step()
    for u in units[:3]:
        journal("hangs", 1, u)
    journal("good", 5, units[3])
    for turn in range(12):
        began = time.monotonic()
        a.step()
        assert time.monotonic() - began < 3
        if turn == 3:
            assert seconds_of(a.got) == [2, 3, 4, 5] and a.state["unread"] == {u: 1 for u in units[:3]}
    assert sorted(e["service"] for e in a.got if e["kind"] == "service.down") == [f"log: {u}" for u in units[:3]]


def test_two_logs_of_one_service_share_the_ticket(tmp_path):
    a = agent(tmp_path, logs=[{"file": n, "parser": "app", "service": "app"} for n in "ab"] + [{"file": "c", "parser": "app", "service": "other"}])

    def said():
        out = [(e["kind"], e["service"]) for e in a.queue]
        a.queue.clear()
        return out
    for _ in range(3):
        for n in "abc":
            a.watch(n, "other" if n == "c" else "app", "x")
    assert set(said()) == {("service.down", "log: app"), ("service.down", "log: other")}
    a.watch("a", "app", "")
    assert said() == [] and a.state["unread"] == {"b": 3, "c": 3}               # b still cannot be read, so the ticket stays
    a.watch("b", "app", None)
    a.watch("a", "app", "x")
    a.watch("b", "app", "")
    assert said() == [("service.up", "log: app")]                               # one failure of a is no report
    a.watch("c", "other", "")
    assert said() == [("service.up", "log: other")]


def installer(tmp_path, *args):
    return subprocess.run(["sh", str(oa.__file__).replace("ontagio_agent.py", "install.sh"), *args], cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)


@pytest.mark.parametrize("args", [("--nonsense",), ("code", "--nonsense")])
def test_the_installer_refuses_unknown_words_and_changes_nothing(tmp_path, args):
    r = installer(tmp_path, *args)
    assert r.returncode != 0 and "ontagio2~" not in r.stdout and not list(tmp_path.iterdir())


@pytest.mark.parametrize("mac,every,real_time", [("", "43200", True), ("yes", "3600", False)])
def test_wazuh_reports_a_changed_file_soon(tmp_path, mac, every, real_time):
    """Wazuh forgets its list of files at each start (seen with 4.14.12): a round every 12 hours alone finds nothing on a computer that is switched off at night."""
    root = Path(__file__).resolve().parents[1]
    text = (root / "install.sh").read_text()
    function = "install_wazuh() {" + text.split("\ninstall_wazuh() {")[1].split("\n}\n")[0] + "\n}\n"
    (tmp_path / "current").symlink_to(root)
    (tmp_path / "etc").mkdir()
    (tmp_path / "bin").mkdir()
    script = f"set -eu\nMAC='{mac}' OPT={tmp_path} TEMP={tmp_path} WAZUH_HOME={tmp_path} ONTAGIO_IP=10.77.0.1 MY_IP=10.77.0.2 WAZUH_READY=yes\nload_wazuh() {{ :; }}; systemctl() {{ :; }}; say() {{ :; }}\n{function}install_wazuh\n"
    subprocess.run(["sh", "-c", script], check=True, timeout=20)
    conf = (tmp_path / "etc/ossec.conf").read_text()
    assert "@" not in conf and f"<frequency>{every}</frequency>\n    <scan_on_start>" in conf and ('<directories realtime="yes">/etc,' in conf) == real_time and conf.count("<directories") == 1
