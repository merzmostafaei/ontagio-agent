"""The window of the icon, on a screen that nobody sees. Stand-ins: the password question (pkexec) with the installer behind it, and the browser."""
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import ontagio_agent as oa
import pytest

LINUX = Path(oa.__file__).parent / "linux"
sys.path.insert(0, str(LINUX))
import window  # noqa: E402

CODE = oa.make_code(b"s" * 32, "A" * 43 + "=", 51820, "100.101.1.2,2001:db8::5", "lap top", "3,4")
READY = shutil.which("Xvfb") and shutil.which("xvfb-run") and Path("/usr/bin/python3").exists() and not subprocess.run(["/usr/bin/python3", "-c", "import gi; gi.require_version('Gtk', '3.0')"], capture_output=True).returncode
DRIVER = r'''
import json, os, sys, time
sys.path.insert(0, sys.argv[1])
import gi; gi.require_version("Gtk", "3.0"); gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk
import window
plan, seen, shots = json.loads(sys.argv[2]), [], os.environ.get("SHOTS")
Gtk.show_uri_on_window = lambda w, link, t: seen.append(["browser", link])
def inside(w):
    yield w
    if isinstance(w, Gtk.Container):
        for c in w.get_children(): yield from inside(c)
def look():
    app = Gtk.Application.get_default()
    if plan and app and getattr(app, "step", "") == plan[0][0]:
        step, press = plan.pop(0)
        def do():
            if shots:
                g = app.w.get_window(); Gdk.pixbuf_get_from_window(g, 0, 0, g.get_width(), g.get_height()).savev(f"{shots}/window-{step}.png", "png", [], [])
            texts = [w.get_text() if isinstance(w, Gtk.Label) else w.get_buffer().get_text(*w.get_buffer().get_bounds(), False) for w in inside(app.w) if isinstance(w, (Gtk.Label, Gtk.TextView))]
            seen.append([step, texts])
            if press == "X": app.w.close()
            else: next(w for w in inside(app.w) if isinstance(w, Gtk.Button) and w.get_label() == press).clicked()
            if press == "Copy code": seen.append(["clipboard", Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).wait_for_text()])
            GLib.timeout_add(100, look)
        GLib.timeout_add(400, do); return False
    return True
GLib.timeout_add(100, look)
GLib.timeout_add_seconds(15, lambda: (print(json.dumps(seen + [["STUCK", plan]])), os._exit(3)))
window.window("--start" in sys.argv)
print(json.dumps(seen))
'''


def test_the_age_of_the_last_message_says_how_it_is(tmp_path):
    assert window.connection(str(tmp_path)) == ""
    (tmp_path / "7").mkdir()
    assert window.connection(str(tmp_path)) == "silent"             # an agent runs and nothing arrived yet
    (tmp_path / "7/sent").touch()
    assert window.connection(str(tmp_path)) == "works" and window.connection(str(tmp_path), time.time() + 200) == "silent"


def test_only_a_real_code_and_a_real_link_are_shown():
    assert window.CODE.fullmatch(CODE) and not window.CODE.fullmatch(CODE + "\n<b>") and not window.CODE.fullmatch("ontagio2~x")
    assert window.LINK.fullmatch("https://login.tailscale.com/a/1b2c3d")
    for bad in ("http://login.tailscale.com/a/1", "https://login.tailscale.com.evil.test/a", "https://evil.test/https://login.tailscale.com/a/1", "https://login.tailscale.com/a/1 --x", "file:///etc/passwd"):
        assert not window.LINK.fullmatch(bad)


def test_the_icon_goes_to_the_desktop_and_away(tmp_path, monkeypatch):
    monkeypatch.setattr(window, "desktop", lambda: str(tmp_path))
    window.put_icon()
    icon = tmp_path / window.ICON
    assert os.access(icon, os.X_OK) and "Name=Connect to Ontagio" in icon.read_text() and "sudo" not in icon.read_text()
    window.take_icon()
    window.take_icon()
    assert not icon.exists()


def play(tmp_path, installer, plan, *more):
    if not READY:
        pytest.skip("needs Xvfb and GTK")
    fake = tmp_path / "pkexec"
    fake.write_text("#!/bin/sh\necho \"$*\" > " + str(tmp_path / "asked") + "\n" + installer)
    fake.chmod(0o755)
    (tmp_path / "driver.py").write_text(DRIVER)
    env = {k: v for k, v in os.environ.items() if k not in ("WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS")} | {"PATH": f"{tmp_path}:/usr/bin:/bin", "GDK_BACKEND": "x11", "NO_AT_BRIDGE": "1", "XDG_RUNTIME_DIR": str(tmp_path)}
    r = subprocess.run(["xvfb-run", "-a", "/usr/bin/python3", "-B", str(tmp_path / "driver.py"), str(LINUX), json.dumps(plan), *more], env=env, capture_output=True, text=True, timeout=40)
    assert r.returncode == 0, r.stdout + r.stderr
    return json.loads(r.stdout.splitlines()[-1])


def test_the_whole_way_in_the_window(tmp_path):
    seen = play(tmp_path, f"""printf '\\n  Ontagio will now do this:\\n   * install Tailscale\\n'; echo @@go; read a; [ "$a" = y ] || exit 1
echo 'ontagio: installing: wireguard-tools'; echo @@tailscale; read a; [ "$a" = y ] || exit 1
echo '@@open https://evil.test/a'; echo '@@open https://login.tailscale.com/a/1b2c3d'; sleep 1.5
echo '@@code {CODE}'; sleep 2; echo @@called; echo 'ontagio: the tunnel works'; sleep 1; echo @@done
""", [["go", "Go on"], ["tailscale", "Sign in"], ["browser", "Open the page again"], ["code", "Copy code"], ["done", "Close"]], "--start")
    said = {k: v for k, v in seen}
    assert (tmp_path / "asked").read_text().strip() == f"{LINUX.parent / 'install.sh'} window"
    assert "install Tailscale" in " ".join(said["go"]) and [v for k, v in seen if k == "browser" and isinstance(v, str)] == ["https://login.tailscale.com/a/1b2c3d"] * 2
    assert CODE in said["code"] and said["clipboard"] == CODE and any("Connected" in t for t in said["done"])


def test_a_closed_window_ends_the_waiting(tmp_path):
    play(tmp_path, f"echo '@@code {CODE}'; read a || echo left > {tmp_path}/left\n", [["code", "X"]], "--start")
    assert (tmp_path / "left").exists()


@pytest.mark.parametrize("installer,words", [("echo 'Error executing command as another user: Request dismissed' >&2; exit 126\n", "Nothing was changed"),
                                             ("echo @@go; read a; echo 'ontagio: the tunnel did not open' >&2; exit 1\n", "the tunnel did not open")])
def test_what_went_wrong_is_said(tmp_path, installer, words):
    plan = [["go", "Go on"]] if "@@go" in installer else []
    seen = play(tmp_path, installer, [*plan, ["failed", "Close"]], "--start")
    assert any(words in t for t in seen[-1][1])


def test_closing_the_window_ends_the_code(tmp_path):
    """The other side: the real agent waits with a code, and the person's end is closed."""
    r, w = os.pipe()
    p = subprocess.Popen(["sh", "-c", f"exec 3<&0 < /dev/null; exec {sys.executable} -B {oa.__file__} code 51899 {'A' * 43}= 100.101.1.2 '' {tmp_path}/call"], stdin=r, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                         env=os.environ | {"ONTAGIO_WINDOW": "yes"})
    os.close(r)
    line = p.stdout.readline().strip()
    assert line.startswith("@@code ") and window.CODE.fullmatch(line[7:]) and p.poll() is None
    os.close(w)
    assert "window was closed" in p.communicate(timeout=10)[0] and p.returncode == 1 and not (tmp_path / "call").exists()


@pytest.mark.parametrize("answer,status", [(None, 0), (b"n\n", 1), (b"", 2)])
def test_signing_in_to_tailscale(tmp_path, answer, status):
    fake = tmp_path / "tailscale"
    fake.write_text("#!/bin/sh\necho \"$*\" > " + str(tmp_path / "args") + "\nprintf '\\nTo authenticate, visit:\\n\\n\\thttps://login.tailscale.com/a/1b2c' >&2; sleep .2; printf '3d\\n\\n' >&2; " + ("sleep .2; echo Success." if answer is None else "exec sleep 30") + "\n")
    fake.chmod(0o755)
    r, w = os.pipe()
    p = subprocess.Popen(["sh", "-c", f"exec 3<&0 < /dev/null; exec {sys.executable} -B {oa.__file__} signin"], stdin=r, stdout=subprocess.PIPE, text=True, env=os.environ | {"ONTAGIO_WINDOW": "yes", "PATH": f"{tmp_path}:{os.environ['PATH']}"})
    os.close(r)
    assert p.stdout.readline() == "@@open https://login.tailscale.com/a/1b2c3d\n"
    if answer:
        os.write(w, answer)
    if answer == b"":
        os.close(w)
    assert p.wait(10) == status and "--accept-dns=false" in (tmp_path / "args").read_text()


def test_the_installer_and_the_window_know_the_same_words():
    said = set(re.findall(r'"(@@[a-z]+)', (LINUX.parent / "install.sh").read_text() + Path(oa.__file__).read_text()))
    assert said == set(re.findall(r'word == "(@@[a-z]+)"', (LINUX / "window.py").read_text())) == {"@@go", "@@tailscale", "@@open", "@@code", "@@called", "@@done"}
