<div align="center">

<img src="docs/img/mascot.svg" alt="The Ontagio mascot with three small agents beside it" width="640">

# Ontagio Agent

**Connect a server or computer to [Ontagio](https://github.com/merzmostafaei/ontagio) with one code.**<br>
A small, read-only agent that reports what matters and keeps your logs where they are.

![Version](https://img.shields.io/badge/version-0.5.0-2ee6c0)
![Python](https://img.shields.io/badge/python-3.9%2B-4cc3ff)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-555)

[Quick start](#quick-start) · [Mac and Windows](#mac-and-windows) · [Everyday commands](#everyday-commands) · [Privacy](#privacy) · [Documentation](#documentation)

</div>

> [!IMPORTANT]
> The agent is one half of Ontagio. You also need the dashboard, which runs on your own computer: **[get Ontagio first](https://github.com/merzmostafaei/ontagio#install)**.
> Ontagio is in a **test phase**: try it out, but do not rely on it yet to protect real customers.

## Quick start

For **Linux** with systemd and `apt` or `dnf`. On the machine you want to watch:

```sh
git clone https://github.com/merzmostafaei/ontagio-agent.git
./ontagio-agent/install.sh
```

Then, in three steps:

1. **Confirm.** The installer lists everything it will change and asks before it does anything.
2. **Copy the code.** With a desktop it appears in a window with a copy button. On a server it appears in the terminal.
3. **Paste it in Ontagio:** **Services → Add a service**. Done: the service shows as connected.

The code works once, for 24 hours, while the installer is still open. Show it to nobody else.

### What gets installed

| Part | What it is for |
|---|---|
| **Ontagio agent** | Reads SSH sign-ins (add more logs later in Ontagio) |
| **WireGuard** | An encrypted tunnel that carries only the messages to Ontagio |
| **Wazuh agent** | Watches system files for changes. Active response is off, so it cannot act |
| **Tailscale** | Added on Debian and Ubuntu if the machine has no public IPv4 address, so Ontagio can find it. Needs a free account |

To leave out an optional part:

```sh
sudo ./ontagio-agent/install.sh --without-wazuh --without-tailscale
```

On a desktop, the installer also leaves an icon, **Connect to Ontagio**, that shows the state of the connection.

## Mac and Windows

No download needed. In Ontagio, open **Services → Add a service → Other ways** and answer three questions. Ontagio gives you **one command** with everything it needs.

| System | Paste the command into | You need |
|---|---|---|
| macOS | Terminal | Python 3 (`xcode-select --install`) and [Homebrew](https://brew.sh) for WireGuard |
| Windows 10/11, Server 2019+ | PowerShell **as administrator** | 64-bit Intel or AMD |

> [!NOTE]
> The Mac and Windows installers have **not yet been tried on real machines**.

This way also works on Linux, if you want to choose the logs from the start.

## Everyday commands

On Linux and macOS, put `sudo` in front.

| Command | What it does |
|---|---|
| `ontagio-agent status` | Is it sending? What is waiting, what was lost? |
| `ontagio-agent test` | Sends one harmless test event |
| `ontagio-agent update` | Installs the version your Ontagio offers |
| `ontagio-agent code` | Shows a new code, to connect again (Linux) |
| `ontagio-agent uninstall` | Removes what the installer added. `uninstall 12` removes only service 12 |

System packages installed along the way (Python, WireGuard, nftables, Tailscale) stay after an uninstall, because other programs may use them by then.

## Privacy

| Leaves your machine | Never leaves your machine |
|---|---|
| The kind of event, such as "refused SSH sign-in" | The text of log lines |
| The time and the name of the log | User names |
| The remote address and open ports | Messages, calls and transcripts |
| Disk, processor and memory use | Passwords and keys |

The Wazuh agent, if installed, separately reports changes to system files to your Ontagio.

- **Read-only.** The agent takes no orders from Ontagio.
- **Harmless when offline.** Up to 5000 events wait on disk. Anything beyond that is counted and shown as lost.
- **Verified downloads.** The installers check what they download against fixed SHA-256 sums or signing keys.

## Documentation

| Guide | |
|---|---|
| [Supported logs](docs/logs.md) | SSH, web servers, Asterisk and any program |
| [Send your own security events](docs/events.md) | One line of JSON, no library needed |
| [راهنمای فارسی](docs/connect.fa.md) | How to connect a service, in Persian |

## For developers

| Path | What it is |
|---|---|
| `ontagio_agent.py` | The agent: one file, Python 3.9+, standard library only |
| `install.sh` · `install.ps1` | Install, status, test, update, uninstall |
| `linux/` · `macos/` · `wazuh/` | Templates used by the installers |
| `tests/` | The test suite (needs `pytest`): `python3 tests/run.py` |

## License

Copyright (C) 2026 merzmostafaei

The Ontagio agent is free software under the [GNU Affero General Public License, version 3](LICENSE) (AGPL-3.0-only). You may use, change and share it, also commercially. Whoever passes on a changed version, or lets others use one over a network, must offer them its source code under the same license. It comes without any warranty.

WireGuard, Tailscale, Wazuh and Python are programs of other people with their own licenses. The installer loads them; they are not part of this repository.
