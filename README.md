# ontagio-agent

What a server or computer needs to be watched by Ontagio: a small program that reads the logs you choose, and the installers for it.
Ontagio itself is another repository. Here is nothing that belongs to one customer or one product.

## Install

**Linux, everything together:**

```sh
gh repo clone merzmostafaei/ontagio-agent
./ontagio-agent/install.sh
```

It installs the agent, WireGuard, the Wazuh agent and, for a device without a public address, Tailscale. With a desktop it does that in a window, and leaves the icon **Connect to Ontagio**; without one, in the terminal. Then it shows **one code**. Paste it in Ontagio: Services → Add a service.
Leave out a part in the terminal: `sudo ./ontagio-agent/install.sh --without-wazuh` or `--without-tailscale`. The code works once; until then show it to nobody.

**Mac, Windows, or without access to this repository:** do not download anything from here. In Ontagio open **Services → Add a service → Other ways** and answer three questions. Ontagio then shows **one
command** for that service. It carries the installer inside it, so the server needs no access to this repository and no GitHub login.

| System | Where to paste it | Needs |
|---|---|---|
| Linux | a terminal | systemd, apt or dnf |
| macOS | Terminal | Python 3 (`xcode-select --install`), and [Homebrew](https://brew.sh) for WireGuard |
| Windows 10/11, Server 2019 or newer | PowerShell **as administrator** | 64-bit Intel or AMD |

The installer shows what it will change and asks before it changes anything. All versions are fixed and every download is checked with SHA-256.

## Afterwards

On Linux and macOS put `sudo` in front.

| Command | What it does |
|---|---|
| `ontagio-agent code` | a new code: to connect this device again, or because the first one was lost (Linux) |
| `ontagio-agent status` | is it sending, what waits, what was lost |
| `ontagio-agent test` | sends one harmless test event |
| `ontagio-agent update` | installs the version that your Ontagio offers now |
| `ontagio-agent uninstall` | removes only what the installer added. `uninstall 12` removes only service 12 |

Packages of the system that were missing before (Python, WireGuard, nftables, Tailscale) stay after an uninstall, because something else may use them
by then. The command names them.

## What is sent

The kind of event (for example "refused SSH sign-in"), the time, the name of the log, the remote address, open ports, and how full the disk,
processor and memory are. **Never** the text of a log line, names of users, messages, calls, transcripts, passwords or keys.

The agent only reads. It takes no orders from Ontagio. If Ontagio is off, your programs notice nothing: events wait in a small file (5000 at
most), and what did not fit is counted and shown in Ontagio as lost.

## The parts

| | |
|---|---|
| `ontagio_agent.py` | the agent. Python 3.9+, no packages |
| `install.sh`, `install.ps1` | install, status, test, update, uninstall |
| `linux/`, `macos/`, `wazuh/` | templates that the installers use |
| `tests/run.py` | all tests of the agent |
| `docs/` | [guide in Persian](docs/connect.fa.md), [own security events](docs/events.md), [formats of logs](docs/logs.md) |

If your program writes its log in a form that the agent does not know, see [docs/logs.md](docs/logs.md).
To report security events that only your program can see, write one line of JSON: [docs/events.md](docs/events.md).
