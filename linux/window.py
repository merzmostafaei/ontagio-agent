#!/usr/bin/env python3
"""The window behind the icon "Connect to Ontagio". It runs as the normal user and has no rights of its own: it starts `install.sh window`
through the system's password question (pkexec), shows what that says, and gives back the answers. Lines that begin with @@ are for this window:

    @@go            the plan is complete: go on?        @@code CODE     the code to copy
    @@tailscale     sign in to Tailscale?               @@called        Ontagio has called
    @@open URL      the sign-in page of Tailscale       @@done          connected

    window.py            the state of the connection, or the way to one
    window.py --start    the way to a connection at once
    window.py --icon     only puts the icon on the desktop of this user (--no-icon takes it away)"""
import glob
import os
import re
import shutil
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.realpath(__file__))
INSTALLER = os.path.join(os.path.dirname(HERE), "install.sh")
RUNNING = "/run/ontagio-agent"          # each agent has a folder here; its file "sent" is as old as its last message to Ontagio
ICON = "ontagio-agent.desktop"
LINK = re.compile(r"https://login\.tailscale\.com/[A-Za-z0-9/_-]{1,200}")
CODE = re.compile(r"ontagio2~[A-Za-z0-9+/=~._,:-]{60,900}")


def connection(folder=RUNNING, now=None):
    """"" (no agent runs here), "works" or "silent"."""
    agents = glob.glob(glob.escape(folder) + "/*/")
    ages = []
    for a in agents:
        try:
            ages.append((now or time.time()) - os.stat(a + "sent").st_mtime)
        except OSError:
            pass
    return "" if not agents else "works" if ages and min(ages) < 90 else "silent"


def desktop():
    try:
        place = subprocess.run(["xdg-user-dir", "DESKTOP"], capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""
    home = os.path.expanduser("~")
    return place if os.path.isdir(place) and os.path.realpath(place) != os.path.realpath(home) else ""


def put_icon():
    place = desktop()
    if not place:
        return
    to = os.path.join(place, ICON)
    shutil.copyfile(os.path.join(HERE, ICON), to)
    os.chmod(to, 0o755)
    # Without this Ubuntu first asks whether the icon may be started.
    subprocess.run(["gio", "set", to, "metadata::trusted", "true"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)


def take_icon():
    place = desktop()
    if place and os.path.lexists(os.path.join(place, ICON)):
        os.unlink(os.path.join(place, ICON))


class Talk:
    """The installer with the rights of the administrator. Every line goes to `heard`, and its end to `ended`, both in the window's own thread."""
    def __init__(self, later, heard, ended):
        self.p = subprocess.Popen(["pkexec", INSTALLER, "window"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", bufsize=1)

        def read():
            for line in self.p.stdout:
                later(heard, line.rstrip("\n"))
            later(ended, self.p.wait())
        threading.Thread(target=read, daemon=True).start()

    def say(self, word):
        try:
            self.p.stdin.write(word + "\n")
            self.p.stdin.flush()
        except (OSError, ValueError):
            pass

    def hang_up(self):
        try:
            self.p.stdin.close()
        except OSError:
            pass


def window(start):
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gdk, Gio, GLib, Gtk

    class App(Gtk.Application):
        def __init__(self):
            super().__init__(application_id="com.ontagio.agent", flags=Gio.ApplicationFlags.FLAGS_NONE)
            self.w = self.talk = None
            self.step, self.lines, self.link, self.closing = "", [], "", False

        def do_activate(self):
            if self.w:                                      # a second click on the icon
                self.w.present()
                return
            self.w = Gtk.ApplicationWindow(application=self, title="Connect to Ontagio", default_width=560, default_height=260, border_width=24)
            self.w.set_position(Gtk.WindowPosition.CENTER)
            icon = os.path.join(HERE, "ontagio.svg")
            try:
                self.w.set_icon_from_file(icon)
            except GLib.Error:
                pass
            self.w.connect("delete-event", self.close)
            if start or not connection():
                self.begin()
            else:
                self.state()

        # --- one page at a time: a title, a text, something in the middle, buttons. The last button is the main one.
        def page(self, step, title, text, middle=(), buttons=()):
            self.step = step
            old = self.w.get_child()
            if old:
                old.destroy()
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
            head = Gtk.Label(xalign=0, wrap=True)
            head.set_markup(f'<span size="x-large" weight="bold">{GLib.markup_escape_text(title)}</span>')
            box.pack_start(head, False, False, 0)
            self.text = Gtk.Label(label=text, xalign=0, wrap=True, max_width_chars=62)
            box.pack_start(self.text, False, False, 0)
            for m in middle:
                box.pack_start(m, isinstance(m, Gtk.ScrolledWindow), True, 0)
            row = Gtk.Box(spacing=10, halign=Gtk.Align.END)
            for i, (label, do) in enumerate(buttons):
                b = Gtk.Button(label=label)
                b.connect("clicked", lambda _, do=do: do())
                if i == len(buttons) - 1:
                    b.get_style_context().add_class("suggested-action")
                    self.main = b
                row.pack_start(b, False, False, 0)
            box.pack_end(row, False, False, 0)
            self.w.add(box)
            box.show_all()
            if buttons:
                self.main.grab_focus()
            if not self.closing:
                self.w.present()

        def words(self, text, height=200):
            view = Gtk.TextView(editable=False, cursor_visible=False, wrap_mode=Gtk.WrapMode.WORD_CHAR, left_margin=10, right_margin=10, top_margin=8, bottom_margin=8)
            view.get_buffer().set_text(text)
            scroll = Gtk.ScrolledWindow(min_content_height=height, shadow_type=Gtk.ShadowType.IN)
            scroll.add(view)
            return scroll

        def state(self):
            if connection() == "works":
                self.page("works", "Connected ✓", "This device is connected to Ontagio and sends its events. There is nothing to do.", (), [("New code…", self.begin), ("Close", self.close)])
            else:
                self.page("silent", "Ontagio does not answer now", "This device was connected before. Is the computer with Ontagio switched on and online? The device connects again by itself and loses nothing in the meantime.", (),
                          [("New code…", self.begin), ("Look again", self.state)])

        def begin(self):
            self.lines, self.link, self.began = [], "", False
            self.wait("Please wait", "The system asks for your password, because programs are installed.")
            try:
                self.talk = Talk(GLib.idle_add, self.heard, self.ended)
            except OSError:
                self.ended(127)

        def wait(self, title, text):
            spin = Gtk.Spinner(halign=Gtk.Align.START)
            spin.set_size_request(28, 28)
            self.page("wait", title, text, (spin,))
            spin.start()

        def heard(self, line):
            word, _, rest = line.partition(" ")
            self.began = self.began or line.startswith(("ontagio:", "@@"))
            if word == "@@go":
                plan = "\n".join(self.lines).strip()
                self.lines = []
                self.page("go", "Connect this device to Ontagio", "This will be done, and nothing else:", (self.words(plan),), [("Cancel", self.close), ("Go on", self.go)])
            elif word == "@@tailscale":
                self.page("tailscale", "Sign in to Tailscale", "With Tailscale, Ontagio finds this device in any network. Sign in with the same account as on the computer of Ontagio. This is needed only once.\n\n"
                          "If both are in the same network you can leave it out.", (), [("Same network, leave it out", self.no_tailscale), ("Sign in", self.sign_in)])
            elif word == "@@open" and LINK.fullmatch(rest):
                self.link = rest
                self.browser()
                self.page("browser", "Sign in in your browser", "Your browser shows the sign-in page of Tailscale. When you are done there, this window goes on by itself.", (),
                          [("Leave it out", self.no_tailscale), ("Open the page again", self.browser)])
            elif word == "@@code" and CODE.fullmatch(rest):
                self.code = rest
                self.page("code", "Your code", "In Ontagio: Services → Add a service → paste this code → Connect.", (self.words(rest, 110), Gtk.Label(
                    label="It works once, for 24 hours, while this window is open. Show it to nobody else.", xalign=0, wrap=True, max_width_chars=62)), [("Cancel", self.close), ("Copy code", self.copy)])
            elif word == "@@called":
                self.wait("Ontagio has called", "The connection is being made. This takes a minute or two.")
            elif word == "@@done":
                self.page("done", "Connected ✓", "This device is connected to Ontagio. You can close this window.", (), [("Close", self.close)])
            elif not line.startswith("@@"):
                self.lines.append(line)
                if self.step == "wait" and line.startswith("ontagio: "):
                    self.text.set_text(line[9:])
            return False

        def go(self):
            self.wait("Installing", "This can take some minutes.")
            self.talk.say("y")

        def sign_in(self):
            self.wait("One moment", "The sign-in page of Tailscale opens in your browser.")
            self.talk.say("y")

        def no_tailscale(self):
            self.wait("Installing", "It goes on without Tailscale.")
            self.talk.say("n")

        def browser(self):
            try:
                Gtk.show_uri_on_window(self.w, self.link, Gdk.CURRENT_TIME)
            except GLib.Error:
                subprocess.Popen(["xdg-open", self.link], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def copy(self):
            board = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
            board.set_text(self.code, -1)
            board.store()
            self.main.set_label("Copied ✓")
            GLib.timeout_add_seconds(3, lambda b=self.main: self.step == "code" and b is self.main and b.set_label("Copy code") and False)

        def ended(self, status):
            self.talk = None
            if self.closing:
                self.quit()
            elif status in (126, 127) and not self.began:                                       # pkexec itself said no
                self.page("failed", "Nothing was changed", "The password was not given, or this user may not install programs." if status == 126 else "The system could not ask for the password. In a terminal: sudo ontagio-agent code", (),
                          [("Close", self.close), ("Try again", self.begin)])
            elif status or self.step != "done":
                said = [x[9:] for x in self.lines if x.startswith("ontagio: ")]
                self.page("failed", "It did not work", said[-1] if said else "The installation stopped.", (self.words("\n".join(self.lines[-60:]).strip(), 140),), [("Close", self.close), ("Try again", self.begin)])
            return False

        def close(self, *_):
            """The installer hears that nobody is here any more: a question or a waiting code ends. What has begun is finished behind the closed window."""
            if self.talk:
                self.closing = True
                self.talk.hang_up()
                self.w.hide()
            else:
                self.quit()
            return True

    return App().run([])


if __name__ == "__main__":
    if sys.argv[1:] == ["--icon"]:
        put_icon()
    elif sys.argv[1:] == ["--no-icon"]:
        take_icon()
    else:
        sys.exit(window(sys.argv[1:] == ["--start"]))
