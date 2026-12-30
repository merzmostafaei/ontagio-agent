#!/bin/sh
# Connects this Linux server or Mac to Ontagio, and looks after the connection later.
#
#   ./install.sh                           (first time, Linux) installs everything and shows ONE code for Ontagio, in a window if there is
#                                          a desktop. Later the icon "Connect to Ontagio" does the same. With sudo: always in the terminal
#   sudo ontagio-agent code                a new code: the old one was lost, or to connect this device again
#   (or, for a Mac and Windows) the command that Ontagio shows in "Connect a service"
#   sudo ontagio-agent status              is it sending, what waits, what was lost
#   sudo ontagio-agent test [ID]           send one harmless test event
#   sudo ontagio-agent update              the version that your Ontagio offers now
#   sudo ontagio-agent uninstall [ID]      remove one service, or everything; only what this program installed
#
# It shows what it will change and asks first. It can be run again at any time. It never touches your programs, their data or
# their settings, and restarts none of them.
set -eu
TAILSCALE_KEY=3e03dacf222698c60b8e2f990b809ca1b3e104de127767864284e6c228f1fb39       # the key that signs its packages
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/homebrew/bin
export PATH
LC_ALL=C
export LC_ALL
umask 022

WAZUH=4.14.12-1
wazuh_sum() {
    case "$1" in
        amd64.deb) echo 10400dd31d93939bf2720bf4d93db5818d067b23dc6cbe90d936b414ab020f6b ;;
        arm64.deb) echo 6e535f6885faa6aea5f28e3d4d92c288b449ffdde49c379e94dfaecd829534b5 ;;
        x86_64.rpm) echo e88574965576621ea5040526090f4d54a8f62d67dcbc6ec19097363787777f30 ;;
        arm64.pkg) echo bed123bb26fb024086620a3894ba665412c0847468dad3a91efb69d372ad0de6 ;;
        intel64.pkg) echo caaf1935719cdc388fc266371ebd0db33adfdef1ce9510557263bdc12082ecd8 ;;
    esac
}

SYSTEM=$(uname -s)
case "$SYSTEM" in Linux) MAC= ;; Darwin) MAC=yes ;; *) echo "ontagio: this system ($SYSTEM) is not supported" >&2; exit 1 ;; esac
OPT=/opt/ontagio-agent                  # the program
SETTINGS=/etc/ontagio-agent             # tunnel.env, and "installed": what we added and must take away again
DATA=/var/lib/ontagio-agent             # for each service: its settings with the key, and the events that wait
COMMAND=/usr/local/bin/ontagio-agent
TUNNEL=ontagio                          # name of the WireGuard interface
WG=/etc/wireguard
WAZUH_HOME=/var/ossec
[ -z "$MAC" ] || WAZUH_HOME=/Library/Ossec
TEMP=
ONE_CODE=
WINDOW=                                 # yes: linux/window.py started us, reads what we print and answers on file number 3
ICON=/usr/share/applications/ontagio-agent.desktop

say() { echo "ontagio: $*"; }
die() { echo "ontagio: $*" >&2; exit 1; }
have() { command -v "$1" > /dev/null 2>&1; }
# Every removal in this file names its place with :? or in full, so an empty variable stops the script and removes nothing.
clean() { [ -z "$TEMP" ] || rm -rf -- "${TEMP:?}"; }
trap clean EXIT
trap 'exit 130' INT TERM HUP
temp() { [ -n "$TEMP" ] || TEMP=$(mktemp -d); }
sum256() { if have sha256sum; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
note() { grep -Fqxs "$1" "$SETTINGS/installed" || echo "$1" >> "$SETTINGS/installed"; }
noted() { grep -Fqxs "$1" "$SETTINGS/installed"; }

YES=
ask() {
    [ -z "$YES" ] || return 0
    if [ -n "$WINDOW" ]; then
        echo "@@go"
        read -r answer <&3 || answer=
        [ "$answer" = y ]
        return
    fi
    (: < /dev/tty) 2> /dev/null || die "there is nobody to ask. Run it in a terminal, or add --yes."
    printf 'ontagio: %s [y/N] ' "$1" > /dev/tty
    read -r answer < /dev/tty || answer=
    case "$answer" in y|Y|yes|s|S|si|sí) return 0 ;; esac
    return 1
}

need_root() { [ "$(id -u)" -eq 0 ] || die "run it with sudo"; }

# --- small jobs in Python, which the agent needs anyway
find_python() {
    for PYTHON in /usr/bin/python3 /usr/local/bin/python3 /opt/homebrew/bin/python3; do
        [ -x "$PYTHON" ] || continue
        # On a Mac without Apple's tools /usr/bin/python3 only opens a window.
        [ -z "$MAC" ] || [ "$PYTHON" != /usr/bin/python3 ] || xcode-select -p > /dev/null 2>&1 || continue
        ! "$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2> /dev/null || return 0
    done
    PYTHON=
    return 1
}

# get PATH FILE: from Ontagio, through the tunnel if there is one. The connection starts at our tunnel address, so it cannot leave another way.
get() {
    "$PYTHON" - "$URL$1" "$BIND" "$2" << 'PY'
import http.client, sys, urllib.request
url, bind, out = sys.argv[1:]
class Inside(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(lambda host, **more: http.client.HTTPConnection(host, source_address=(bind, 0), **more), req)
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None
try:
    o = urllib.request.build_opener(Stay, Inside, urllib.request.ProxyHandler({})) if bind else urllib.request.build_opener(Stay)
    data = o.open(url, timeout=6).read(8 * 1024 * 1024)
except (OSError, ValueError):
    sys.exit(1)
with open(out, "wb") as f:
    f.write(data)
PY
}

field() { "$PYTHON" -c 'import json, sys; print(json.load(open(sys.argv[1])).get(sys.argv[2], ""))' "$1" "$2"; }

# write_settings ID: agent.json for this service. The key is added by "enroll".
write_settings() {
    "$PYTHON" - "$DATA/$1" "$URL" "$BIND" "${DOCKER_ROOT:-}" "$LOGS" << 'PY'
import json, os, sys, tempfile
folder, url, bind, docker_root, logs = sys.argv[1:]
c = {"url": url, "every_seconds": 15, "logs": [], "services": [], "destinations": []}
if bind:
    c["bind"] = bind
if docker_root:
    c["docker_root"] = docker_root
for line in filter(None, logs.split("\n")):
    kind, parser, name = line.split(":", 2)
    label = "ssh" if parser == "ssh" else os.path.basename(name).split(".")[0][:60] if kind == "file" else name.removesuffix(".service")[:60]
    c["logs"].append({kind: name, "parser": parser, "service": label})
    if kind == "journal" and parser != "ssh":
        c["services"].append({"name": label, "unit": name})
fd, part = tempfile.mkstemp(dir=folder)
with os.fdopen(fd, "w") as f:
    json.dump(c, f, indent=1)
os.replace(part, os.path.join(folder, "agent.json"))
PY
}

# --- what is there
services() { for d in "$DATA"/*/agent.json; do [ ! -f "$d" ] || basename "$(dirname "$d")"; done; }
valid_id() { case "$1" in ''|*[!0-9]*) return 1 ;; esac; }
is_active() { if [ -n "$MAC" ]; then launchctl print "system/com.ontagio.agent.$1" > /dev/null 2>&1; else systemctl is-active --quiet "ontagio-agent@$1"; fi; }

read_tunnel() {
    [ -f "$SETTINGS/tunnel.env" ] || return 1
    . "$SETTINGS/tunnel.env"
}

free_port() {
    PORT=51820
    while [ "$PORT" -lt 51840 ]; do
        if [ -n "$MAC" ]; then lsof -nP -iUDP:"$PORT" > /dev/null 2>&1 || return 0
        else [ -n "$(ss -Hlnu "sport = :$PORT" 2> /dev/null)" ] || return 0; fi
        PORT=$((PORT + 1))
    done
    die "the UDP ports 51820 to 51839 are all in use"
}

private() {
    case "$1" in
        10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|169.254.*|fd*|fe80*) return 0 ;;
        100.*) second=${1#100.}; second=${second%%.*}; [ "$second" -ge 64 ] && [ "$second" -le 127 ] ;;
        *) return 1 ;;
    esac
}

# The addresses at which Ontagio may find this machine: public ones first. A cloud machine often knows only a private one; its cloud knows the other.
find_addresses() {
    if [ -n "$MAC" ]; then
        all=$(ifconfig | awk '/^[a-z]/ {i=$1} /inet / && i !~ /^(lo|utun|bridge)/ {print $2}')
    else
        all=$(ip -o addr show scope global 2> /dev/null | awk '$2 !~ /^(docker|br-|veth|virbr|wg|tun|tap|cni|flannel|ontagio)/ && !/temporary|deprecated/ {sub("/.*", "", $4); print $4}')
    fi
    public='' near=''
    for a in $all; do if private "$a"; then near="$near $a"; else public="$public $a"; fi; done
    if [ -z "$public" ] && [ -z "$MAC" ]; then
        public=$("$PYTHON" - << 'PY' 2> /dev/null || :
import ipaddress, urllib.request
o = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def ask(path, method="GET", **headers):
    return o.open(urllib.request.Request("http://169.254.169.254" + path, method=method, headers=headers), timeout=1).read(200).decode().strip()
def aws():
    t = ask("/latest/api/token", "PUT", **{"X-aws-ec2-metadata-token-ttl-seconds": "60"})
    return ask("/latest/meta-data/public-ipv4", **{"X-aws-ec2-metadata-token": t})
def google():
    return ask("/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip", **{"Metadata-Flavor": "Google"})
def azure():
    return ask("/metadata/instance/network/interface/0/ipv4/ipAddress/0/publicIpAddress?api-version=2021-02-01&format=text", Metadata="true")
for f in (aws, google, azure):
    try:
        print(ipaddress.ip_address(f()))
        break
    except (OSError, ValueError):
        pass
PY
)
    fi
    if [ -z "$public" ] && [ -z "$YES$ONE_CODE" ]; then
        printf 'ontagio: I find no public address here. If you know one (the address that you use with SSH), type it.\n         If this machine is in the same home or office network as Ontagio, just press Enter: ' > /dev/tty
        read -r public < /dev/tty || public=
        public=$(printf %s "$public" | tr -cd '0-9a-fA-F:.')
    fi
    # shellcheck disable=SC2086
    ADDRESSES=$(printf '%s\n' $(tailscale_address) $public $near | awk 'NF && !s[$0]++' | head -n 4 | paste -sd, -)
}

# --- Tailscale: a program of another company. With it Ontagio finds this device in any network, also behind a router. Our own tunnel runs inside it.
tailscale_state() { ! have tailscale || tailscale status --json 2> /dev/null | sed -n 's/^ *"BackendState": "\([A-Za-z]*\)".*/\1/p' | head -n 1; }
tailscale_address() { [ "$(tailscale_state)" != Running ] || tailscale ip -4 2> /dev/null | head -n 1; }

tailscale_source() {        # prints where its packages for this system are, or nothing
    [ -r /etc/os-release ] && have apt-get || return 0
    ( . /etc/os-release
      case "$ID" in
          ubuntu|debian) [ -z "${VERSION_CODENAME:-}" ] || echo "$ID $VERSION_CODENAME" ;;
          parrot) [ "${VERSION_ID%%.*}" != 7 ] || echo "debian trixie" ;;
      esac )
}

install_tailscale() {
    # shellcheck disable=SC2046
    set -- $(tailscale_source)
    temp
    "$PYTHON" -c 'import shutil, sys, urllib.request; shutil.copyfileobj(urllib.request.urlopen(sys.argv[1], timeout=60), open(sys.argv[2], "wb"))' "https://pkgs.tailscale.com/stable/$1/$2.noarmor.gpg" "$TEMP/tailscale.gpg" 2> /dev/null &&
        [ "$(sum256 "$TEMP/tailscale.gpg")" = "$TAILSCALE_KEY" ] || { say "the key of Tailscale could not be loaded or is another one. It goes on without Tailscale."; return 0; }
    say "installing Tailscale"
    install -m 644 "$TEMP/tailscale.gpg" /usr/share/keyrings/tailscale-archive-keyring.gpg
    echo "deb [signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg] https://pkgs.tailscale.com/stable/$1 $2 main" > /etc/apt/sources.list.d/tailscale.list
    if DEBIAN_FRONTEND=noninteractive apt-get update -qq 2> /dev/null; DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y -qq --no-remove tailscale > /dev/null; then note "package tailscale"
    else
        rm -f -- /etc/apt/sources.list.d/tailscale.list
        say "Tailscale could not be installed. It goes on without."
    fi
}

sign_in_to_tailscale() {
    have tailscale && [ "$(tailscale_state)" != Running ] || return 0
    if [ -n "$WINDOW" ]; then
        echo "@@tailscale"
        read -r answer <&3 || die "stopped, because the window was closed"
        [ "$answer" = y ] || return 0
        result=0
        "$PYTHON" -B "$1/ontagio_agent.py" signin || result=$?
        [ "$result" -ne 2 ] || die "stopped, because the window was closed"
        [ "$result" -eq 0 ] || say "it goes on without Tailscale"
        return 0
    fi
    [ -z "$YES" ] && (: < /dev/tty) 2> /dev/null || { say "Tailscale is not signed in. If Ontagio is in another network: sudo tailscale up, then sudo ontagio-agent code"; return 0; }
    printf 'ontagio: Sign in to Tailscale now? It shows a link to open. Use the same account as on the computer of Ontagio.\n         Only if both are in the same network it is not needed: then type n. [Y/n] ' > /dev/tty
    read -r answer < /dev/tty || answer=n
    case "$answer" in n|N|no) return 0 ;; esac
    tailscale up --accept-dns=false --timeout=10m || say "it is not signed in. Later: sudo tailscale up, then sudo ontagio-agent code"
}

connection_code() {
    text="ontagio~$SERVICE~$("$WG_TOOL" pubkey < "$SETTINGS/tunnel.key")~$PORT~$MY_IP~$ADDRESSES"
    temp
    printf %s "$text" > "$TEMP/code"
    echo "$text~$(sum256 "$TEMP/code" | cut -c1-8)"
}

# --- the tunnel
write_tunnel() {
    mkdir -p "$SETTINGS" "$WG"
    chmod 700 "$SETTINGS" "$WG"
    [ ! -e "$WG/$TUNNEL.conf" ] || noted tunnel || die "$WG/$TUNNEL.conf exists and is not ours. Nothing was changed."
    note tunnel
    [ -s "$SETTINGS/tunnel.key" ] || (umask 077; "$WG_TOOL" genkey > "$SETTINGS/tunnel.key")
    printf 'ONTAGIO_KEY=%s\nONTAGIO_IP=%s\nMY_IP=%s\nPORT=%s\n' "$ONTAGIO_KEY" "$ONTAGIO_IP" "$MY_IP" "$PORT" > "$SETTINGS/tunnel.env"
    (umask 077; {
        echo "# Made by ontagio-agent. Only the address of Ontagio goes through this tunnel; all other traffic stays as it is."
        echo "[Interface]"
        echo "Address = $MY_IP/32"
        echo "ListenPort = $PORT"
        echo "PrivateKey = $(cat "$SETTINGS/tunnel.key")"
        if [ -z "$MAC" ] && have nft; then
            echo "# Nobody can open a connection to this machine through the tunnel, not even Ontagio. Only answers come in."
            echo "PostUp = nft 'table inet ontagio_agent { chain input { type filter hook input priority -10; iifname \"%i\" ct state established,related accept; iifname \"%i\" drop; }; chain forward { type filter hook forward priority -10; iifname \"%i\" drop; oifname \"%i\" drop; }; }'"
            echo "PostDown = nft delete table inet ontagio_agent"
        fi
        echo "[Peer]"
        echo "PublicKey = $ONTAGIO_KEY"
        echo "AllowedIPs = $ONTAGIO_IP/32"
    } > "$WG/$TUNNEL.conf")
}

ufw_on() { [ -z "$MAC" ] && have ufw && ufw status 2> /dev/null | grep -q '^Status: active'; }
firewalld_on() { [ -z "$MAC" ] && have firewall-cmd && firewall-cmd --state > /dev/null 2>&1; }

open_firewall() {
    if ufw_on; then
        ufw status | grep -q "^$PORT/udp .*ALLOW" || { ufw allow "$PORT/udp" comment ontagio-agent > /dev/null && note "ufw $PORT"; }
    elif firewalld_on; then
        firewall-cmd -q --query-port="$PORT/udp" || { firewall-cmd -q --add-port="$PORT/udp"; firewall-cmd -q --permanent --add-port="$PORT/udp"; note "firewalld $PORT"; }
    fi
}

start_tunnel() {
    if [ -n "$MAC" ]; then
        cat > /Library/LaunchDaemons/com.ontagio.tunnel.plist << PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.ontagio.tunnel</string>
<key>ProgramArguments</key><array><string>$(command -v wg-quick)</string><string>up</string><string>$WG/$TUNNEL.conf</string></array>
<key>EnvironmentVariables</key><dict><key>PATH</key><string>$PATH</string></dict>
<key>RunAtLoad</key><true/><key>LaunchOnlyOnce</key><true/>
</dict></plist>
PLIST
        wg-quick down "$WG/$TUNNEL.conf" > /dev/null 2>&1 || :
        wg-quick up "$WG/$TUNNEL.conf" > /dev/null 2>&1 || die "the tunnel does not start. See: sudo wg-quick up $WG/$TUNNEL.conf"
        return 0
    fi
    systemctl enable -q "wg-quick@$TUNNEL"
    systemctl restart "wg-quick@$TUNNEL" || die "the tunnel does not start. See: journalctl -u wg-quick@$TUNNEL"
}

stop_tunnel() {
    if [ -n "$MAC" ]; then
        wg-quick down "$WG/$TUNNEL.conf" > /dev/null 2>&1 || :
        rm -f -- /Library/LaunchDaemons/com.ontagio.tunnel.plist
    else
        systemctl disable -q --now "wg-quick@$TUNNEL" 2> /dev/null || :
    fi
    rm -f -- "${WG:?}/${TUNNEL:?}.conf"
}

reachable() { temp; get /agent/version "$TEMP/version.json" 2> /dev/null; }

# --- packages
MISSING=
missing_packages() {
    MISSING=
    if [ -n "$MAC" ]; then
        find_python || die "Python 3 is missing. Run: xcode-select --install   and then this command again."
        [ -z "$ONTAGIO_KEY" ] || have wg-quick || { have brew || die "WireGuard for the Mac comes from Homebrew (https://brew.sh). Install Homebrew, then run this command again."; MISSING=wireguard-tools; }
        return 0
    fi
    have systemctl || die "this Linux has no systemd; it is not supported"
    find_python || MISSING=python3
    if [ -n "$ONTAGIO_KEY" ]; then
        have wg-quick || MISSING="$MISSING wireguard-tools"
        have nft || MISSING="$MISSING nftables"
    fi
    # The Wazuh package for Debian and Ubuntu does not install without it.
    [ -z "${WITH_WAZUH:-}${want_wazuh:-}" ] || ! have dpkg || dpkg -s lsb-release > /dev/null 2>&1 || MISSING="$MISSING lsb-release"
    [ -z "$MISSING" ] || have apt-get || have dnf || die "install these packages first, then run this command again: $MISSING"
}

install_packages() {
    [ -n "$MISSING" ] || return 0
    say "installing: $MISSING"
    # shellcheck disable=SC2086
    if [ -n "$MAC" ]; then sudo -u "${SUDO_USER:?run it with sudo from your own account}" brew install $MISSING
    elif have apt-get; then DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y -qq --no-install-recommends $MISSING > /dev/null
    else dnf install -y -q $MISSING; fi || die "the packages could not be installed"
    for p in $MISSING; do note "package $p"; done
    find_python || die "this system has no Python 3.9 or newer"
}

# --- the program itself: one archive from Ontagio, checked against the sum in the command
install_program() {
    temp
    rm -rf -- "${TEMP:?}/new"
    get /agent/bundle "$TEMP/bundle.tar.gz" || die "Ontagio did not send the program. Run the command again."
    [ "$(sum256 "$TEMP/bundle.tar.gz")" = "$1" ] || die "the program is not the one that the command names (its checksum is different). Ask Ontagio for a new command."
    mkdir "$TEMP/new"
    tar -xzf "$TEMP/bundle.tar.gz" -C "$TEMP/new" --no-same-owner
    put_program
}

put_program() {         # $TEMP/new becomes the program
    VERSION=$(sed -n 's/^VERSION = "\([0-9][0-9.]*\)"$/\1/p' "$TEMP/new/ontagio_agent.py")
    [ -n "$VERSION" ] || die "the archive is not complete"
    mkdir -p "$OPT" "$(dirname "$COMMAND")"
    rm -rf -- "${OPT:?}/${VERSION:?}.new"
    cp -R "$TEMP/new" "$OPT/$VERSION.new"
    chmod -R go-w,a+rX "$OPT/$VERSION.new"
    rm -rf -- "${OPT:?}/${VERSION:?}"
    mv "$OPT/$VERSION.new" "$OPT/$VERSION"
    chmod 755 "$OPT/$VERSION/install.sh"
    ln -sfn "$VERSION" "$OPT/current"
    [ ! -e "$COMMAND" ] || [ -L "$COMMAND" ] || die "$COMMAND exists and is not ours"
    ln -sfn "$OPT/current/install.sh" "$COMMAND"
    [ -n "$MAC" ] || { install -m 644 "$OPT/current/linux/ontagio-agent@.service" /etc/systemd/system/; systemctl daemon-reload; put_icon; }
}

# --- the icon "Connect to Ontagio", only where there is a desktop
can_window() { "$PYTHON" -c 'import gi; gi.require_version("Gtk", "3.0")' > /dev/null 2>&1 && have pkexec; }
as_person() {           # as_person UID ARGUMENT: window.py puts or takes the icon on the desktop with the rights of that person, never with ours
    entry=$(getent passwd "$1") || return 0
    runuser -u "$(echo "$entry" | cut -d: -f1)" -- env HOME="$(echo "$entry" | cut -d: -f6)" XDG_RUNTIME_DIR="/run/user/$1" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$1/bus" \
        "$PYTHON" -I -B "$OPT/current/linux/window.py" "$2" < /dev/null > /dev/null 2>&1 || :
}
put_icon() {
    [ -f "$OPT/current/linux/window.py" ] && can_window || return 0
    mkdir -p "$(dirname "$ICON")"
    install -m 644 "$OPT/current/linux/ontagio-agent.desktop" "$ICON"
    person=${PKEXEC_UID:-${SUDO_UID:-0}}
    # Once for each person: whoever throws the icon away does not get it again.
    if valid_id "$person" && [ "$person" -ne 0 ] && ! noted "icon $person"; then as_person "$person" --icon; note "icon $person"; fi
}
take_icon() {
    [ -z "$MAC" ] || return 0
    ! find_python || sed -n 's/^icon //p' "$SETTINGS/installed" 2> /dev/null | while read -r p; do ! valid_id "$p" || as_person "$p" --no-icon; done
    rm -f -- "${ICON:?}"
}

make_user() {
    [ -z "$MAC" ] || return 0
    if ! id ontagio-agent > /dev/null 2>&1; then
        useradd --system --user-group --home-dir "$DATA" --no-create-home --shell /usr/sbin/nologin ontagio-agent
        note user
    fi
    for g in adm systemd-journal; do ! getent group "$g" > /dev/null || usermod -aG "$g" ontagio-agent; done
}

# May the agent read these logs with its own rights? If not, this one service gets the right to read files (not to change any).
grant_reading() {
    [ -z "$MAC" ] || return 0
    drop=/etc/systemd/system/ontagio-agent@$1.service.d
    all='' home=''
    while IFS=: read -r kind _ name; do
        case "$kind" in
            docker) all=yes ;;
            file) case "$name" in /home/*|/root/*) home=yes ;; esac
                  [ ! -e "$name" ] || runuser -u ontagio-agent -- test -r "$name" || all=yes ;;
        esac
    done << LIST
$LOGS
LIST
    rm -rf -- "/etc/systemd/system/ontagio-agent@${1:?}.service.d"
    [ -n "$all$home" ] || return 0
    mkdir -p "$drop"
    {
        echo "# Made by ontagio-agent: a chosen log can only be read by root."
        echo "[Service]"
        [ -z "$all" ] || printf 'CapabilityBoundingSet=CAP_DAC_READ_SEARCH\nAmbientCapabilities=CAP_DAC_READ_SEARCH\n'
        [ -z "$home" ] || echo "ProtectHome=read-only"
    } > "$drop/reading.conf"
}

start_service() {
    if [ -n "$MAC" ]; then
        plist=/Library/LaunchDaemons/com.ontagio.agent.$1.plist
        sed "s#@ID@#$1#g; s#@PYTHON@#$PYTHON#; s#@PROGRAM@#$OPT/current/ontagio_agent.py#; s#@DATA@#$DATA/$1#g" "$OPT/current/macos/com.ontagio.agent.plist" > "$plist"
        launchctl bootout "system/com.ontagio.agent.$1" 2> /dev/null || :
        launchctl bootstrap system "$plist"
    else
        systemctl daemon-reload
        systemctl enable -q "ontagio-agent@$1"
        systemctl restart "ontagio-agent@$1"
    fi
}

agent() {       # agent COMMAND ID
    "$PYTHON" -B "$OPT/current/ontagio_agent.py" "$1" "$DATA/$2/agent.json"
}

# --- Wazuh: watches the files of the system. It reads no logs (the Ontagio agent does), and it can never act: active response is off.
load_wazuh() {          # the package; it does not run yet
    WAZUH_READY=
    if [ -e "$WAZUH_HOME/etc/ossec.conf" ] && ! noted wazuh; then
        say "there is already a Wazuh agent here that we did not install. It stays as it is."
        return 0
    fi
    arch=$(uname -m)
    if [ -n "$MAC" ]; then
        case "$arch" in arm64) end=arm64.pkg ;; *) end=intel64.pkg ;; esac
        from=https://packages.wazuh.com/4.x/macos/wazuh-agent-$WAZUH.$end
    elif have dpkg; then
        end=$(dpkg --print-architecture).deb
        from=https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_${WAZUH}_$end
    else
        end=$arch.rpm
        from=https://packages.wazuh.com/4.x/yum/wazuh-agent-$WAZUH.$end
    fi
    sum=$(wazuh_sum "$end")
    [ -n "$sum" ] || { say "there is no Wazuh agent for this computer ($end). It goes on without."; return 0; }
    temp
    if ! noted "wazuh $WAZUH"; then
        say "loading the Wazuh agent $WAZUH"
        "$PYTHON" -c 'import shutil, sys, urllib.request; shutil.copyfileobj(urllib.request.urlopen(sys.argv[1], timeout=60), open(sys.argv[2], "wb"))' "$from" "$TEMP/wazuh.$end" ||
            { say "Wazuh could not be loaded. The connection works without it; run the command again to try once more."; return 0; }
        [ "$(sum256 "$TEMP/wazuh.$end")" = "$sum" ] || die "the Wazuh package has a wrong checksum. It was not installed."
        note wazuh
        case "$end" in
            *.deb) dpkg -i "$TEMP/wazuh.$end" > /dev/null ;;
            *.rpm) rpm -U --replacepkgs "$TEMP/wazuh.$end" ;;
            *.pkg) installer -pkg "$TEMP/wazuh.$end" -target / > /dev/null ;;
        esac
        note "wazuh $WAZUH"
    fi
    WAZUH_READY=yes
}

install_wazuh() {
    load_wazuh
    [ -n "$WAZUH_READY" ] || return 0
    # In real time: Wazuh forgets its list of files at each start, so with a slow round alone a computer that is switched off every day would never report a change.
    watched='    <directories realtime="yes">/etc,/usr/bin,/usr/sbin,/bin,/sbin,/boot</directories>'
    every=43200
    [ -z "$MAC" ] || every=3600            # Wazuh has no real time on a Mac
    [ -z "$MAC" ] || watched='    <directories>/etc,/usr/local/bin,/usr/local/sbin,/Library/LaunchDaemons,/Library/LaunchAgents</directories>'
    sed "s/@ONTAGIO@/$ONTAGIO_IP/; s/@NAME@/ontagio-$MY_IP/; s#@DIRECTORIES@#$watched#; s/@EVERY@/$every/" "$OPT/current/wazuh/ossec.conf" > "$TEMP/ossec.conf"
    cat "$TEMP/ossec.conf" > "$WAZUH_HOME/etc/ossec.conf"               # keeps the owner and the rights of the file
    if [ -n "$MAC" ]; then "$WAZUH_HOME/bin/wazuh-control" restart > /dev/null || say "the Wazuh agent did not start"
    else systemctl daemon-reload; systemctl enable -q wazuh-agent; systemctl restart wazuh-agent || say "the Wazuh agent did not start"; fi
}

remove_wazuh() {
    noted wazuh || return 0
    if [ -n "$MAC" ]; then
        "$WAZUH_HOME/bin/wazuh-control" stop > /dev/null 2>&1 || :
        rm -rf -- /Library/Ossec /Library/StartupItems/WAZUH
        rm -f -- /Library/LaunchDaemons/com.wazuh.agent.plist
        pkgutil --forget com.wazuh.pkg.wazuh-agent > /dev/null 2>&1 || :
        return 0
    fi
    systemctl disable -q --now wazuh-agent 2> /dev/null || :
    if have dpkg; then DEBIAN_FRONTEND=noninteractive dpkg --purge wazuh-agent > /dev/null 2>&1; else rpm -e wazuh-agent; fi || say "the Wazuh agent could not be removed: remove the package wazuh-agent by hand"
    rm -rf -- /var/ossec
}

# --- commands
readable_logs() {
    while IFS=: read -r kind _ name; do
        case "$kind" in
            '') ;;
            docker) echo "       - the log of the Docker container $name" ;;
            journal) echo "       - the journal of $name" ;;
            system) echo "       - sign-ins to this computer (SSH)" ;;
            *) echo "       - $name" ;;
        esac
    done << LIST
$LOGS
LIST
}

find_ssh() {
    if [ -n "$MAC" ]; then echo system:ssh:macos-ssh; return; fi
    for u in ssh.service sshd.service; do
        ! systemctl cat "$u" > /dev/null 2>&1 || { echo "journal:ssh:$u"; return; }
    done
    echo journal:ssh:ssh.service
}

add_log() {
    case "$1" in
        ssh) l=$(find_ssh) ;;
        file:web:/*|file:app:/*|file:asterisk:/*|file:ssh:/*|docker:web:*|docker:app:*|docker:asterisk:*|journal:web:*|journal:app:*|journal:asterisk:*) l=$1 ;;
        *) die "unknown log: $1" ;;
    esac
    LOGS="$LOGS${LOGS:+
}$l"
}

install_all() {
    need_root
    ONE_CODE=''
    SERVICE='' TOKEN='' URL='' SUM='' ONTAGIO_KEY='' ONTAGIO_IP='' MY_IP='' WITH_WAZUH='' LOGS='' BIND='' PORT='' DOCKER_ROOT='' ADDRESSES=''
    while [ $# -gt 0 ]; do
        case "$1" in --yes) YES=yes; shift; continue ;; --wazuh) WITH_WAZUH=yes; shift; continue ;; esac
        [ $# -ge 2 ] || die "the command is not complete. Copy it again from Ontagio, with its button."
        case "$1" in
            --service) SERVICE=$2 ;; --token) TOKEN=$2 ;; --url) URL=$2 ;; --sum) SUM=$2 ;; --log) add_log "$2" ;;
            --tunnel-key) ONTAGIO_KEY=$2 ;; --tunnel-ip) ONTAGIO_IP=$2 ;; --my-ip) MY_IP=$2 ;; --port) PORT=$2 ;; --address) ADDRESSES=$2 ;;
            *) die "unknown option $1. Copy the command again from Ontagio, with its button." ;;
        esac
        shift 2
    done
    valid_id "$SERVICE" && [ -n "$TOKEN" ] && [ -n "$URL" ] && [ ${#SUM} -eq 64 ] || die "the command is not complete. Copy it again from Ontagio, with its button."
    [ -z "$ONTAGIO_KEY" ] || { [ ${#ONTAGIO_KEY} -eq 44 ] && [ -n "$ONTAGIO_IP" ] && [ -n "$MY_IP" ]; } || die "the command is not complete. Copy it again from Ontagio, with its button."
    asked_key=$ONTAGIO_KEY OLD_TUNNEL=''
    if [ -n "$asked_key" ]; then
        if [ -f "$SETTINGS/tunnel.env" ]; then
            read_tunnel
            [ "$ONTAGIO_KEY" = "$asked_key" ] || die "this machine already has a tunnel to another Ontagio. Remove it first: sudo ontagio-agent uninstall"
            OLD_TUNNEL=yes          # another service of this machine may use it: both share it, and it stays as it is
        else
            [ -n "$MAC" ] || ! ip -o addr show 2> /dev/null | grep -Fq " $ONTAGIO_IP/" || die "the address $ONTAGIO_IP is already used on this machine. Is this the computer of Ontagio itself?"
            [ -n "$PORT" ] || free_port
        fi
        BIND=$MY_IP
    fi
    missing_packages
    ! printf '%s\n' "$LOGS" | grep -q '^docker:' || [ -n "$MAC" ] || DOCKER_ROOT=$(docker info -f '{{.DockerRootDir}}' 2> /dev/null || :)

    echo
    echo "  Ontagio will now do this on $(hostname), and nothing else:"
    echo
    [ -z "$MISSING" ] || echo "   * install these packages of your system: $MISSING"
    if [ -n "$OLD_TUNNEL" ]; then
        echo "   * use the tunnel to Ontagio that this machine already has"
    elif [ -n "$asked_key" ]; then
        echo "   * a WireGuard tunnel \"$TUNNEL\" that carries only the messages to Ontagio. It listens on UDP port $PORT."
        ! ufw_on || echo "   * open UDP port $PORT in the firewall ufw"
        ! firewalld_on || echo "   * open UDP port $PORT in the firewall firewalld"
    fi
    echo "   * install the Ontagio agent in $OPT. It only reads, and it uses little memory and processor time. It reads:"
    readable_logs
    echo "     It sends only the kind of event, the time and the remote address. Never the text of a log, names, messages or passwords."
    [ -z "$WITH_WAZUH" ] || echo "   * install the Wazuh agent $WAZUH. It watches the files of the system and only reports; it cannot act (active response is off)."
    echo
    echo "  Your programs are not changed and not restarted. To undo everything: sudo ontagio-agent uninstall"
    echo
    ask "Go on?" || die "nothing was changed"

    mkdir -p "$SETTINGS" "$DATA"
    chmod 700 "$SETTINGS"
    chmod 711 "$DATA"
    install_packages
    WG_TOOL=$(command -v wg || :)
    if [ -n "$asked_key" ]; then
        if [ -z "$OLD_TUNNEL" ] || ! { [ -n "$MAC" ] || systemctl is-active --quiet "wg-quick@$TUNNEL"; }; then
            write_tunnel
            open_firewall
            start_tunnel
        fi
        if ! reachable; then
            [ -n "$ADDRESSES" ] || find_addresses
            echo
            echo "  Now copy this line and paste it in Ontagio:"
            echo
            connection_code
            echo
            say "waiting for Ontagio to open the tunnel. Leave this window open; it goes on by itself."
            tries=${ONTAGIO_WAIT:-240}
            until reachable; do
                tries=$((tries - 1))
                [ "$tries" -gt 0 ] || die "Ontagio did not come through. Look at the page in Ontagio: it says why. When that is solved, run the same command again."
                sleep 5
            done
        fi
        say "the tunnel works"
    else
        reachable || die "Ontagio does not answer at $URL. Check that this machine can open that address."
    fi
    install_program "$SUM"
    finish
}

finish() {              # the tunnel works and the program is here: this service gets its settings and its own key, and starts
    make_user
    mkdir -p "$DATA/$SERVICE"
    chmod 700 "$DATA/$SERVICE"
    # The old key stays usable until Ontagio has accepted the new one.
    [ ! -f "$DATA/$SERVICE/agent.json" ] || cp -p "$DATA/$SERVICE/agent.json" "$DATA/$SERVICE/agent.before.json"
    if [ -n "$ONE_CODE" ] && [ -f "$DATA/$SERVICE/agent.json" ]; then
        # The same device again: it goes on reading what it read. Only its key is new.
        "$PYTHON" - "$DATA/$SERVICE/agent.json" "$URL" "$BIND" << 'PY'
import json, os, sys
path, url, bind = sys.argv[1:]
c = json.load(open(path))
c.update(url=url, bind=bind)
c.pop("key", None)
with open(path + ".new", "w") as f:
    json.dump(c, f, indent=1)
os.replace(path + ".new", path)
PY
        LOGS=$("$PYTHON" -c 'import json, sys
for g in json.load(open(sys.argv[1]))["logs"]:
    k = next(k for k in ("file", "docker", "journal", "system") if k in g)
    print(k, g["parser"], g[k], sep=":")' "$DATA/$SERVICE/agent.json")
    else write_settings "$SERVICE"; fi
    if ! printf '%s\n' "$TOKEN" | agent enroll "$SERVICE"; then
        if [ -f "$DATA/$SERVICE/agent.before.json" ]; then mv "$DATA/$SERVICE/agent.before.json" "$DATA/$SERVICE/agent.json"; else rm -rf -- "${DATA:?}/${SERVICE:?}"; fi
        exit 1
    fi
    rm -f -- "${DATA:?}/${SERVICE:?}/agent.before.json"
    [ -n "$MAC" ] || chown -R ontagio-agent:ontagio-agent "$DATA/$SERVICE"
    grant_reading "$SERVICE"
    start_service "$SERVICE"
    [ -z "$WITH_WAZUH" ] || [ -z "$asked_key" ] || install_wazuh
    agent test "$SERVICE"
    echo
    say "DONE. This machine is connected (agent $VERSION). Ontagio shows it as connected."
}

# Everything together, and one code. Nothing from Ontagio is needed before.
setup() {
    need_root
    [ -z "$MAC" ] || die "this way is for Linux. For a Mac use the command that Ontagio shows: Services > Add a device > Other ways."
    ONE_CODE=yes LOGS='' BIND='' DOCKER_ROOT='' ADDRESSES='' TOKEN='' want_wazuh=yes want_tailscale=yes
    for a in "$@"; do
        case "$a" in --yes) YES=yes ;; --without-wazuh) want_wazuh='' ;; --without-tailscale) want_tailscale='' ;;
            *) die "unknown option $a. There are: --without-wazuh --without-tailscale --yes" ;; esac
    done
    from=$(dirname "$(readlink -f "$0")")
    [ -f "$from/ontagio_agent.py" ] && [ -f "$from/linux/ontagio-agent@.service" ] && [ -f "$from/wazuh/ossec.conf" ] || die "run it in the folder that you got with git clone"
    ONTAGIO_KEY=later
    missing_packages
    free_port
    before=''
    [ ! -f "$SETTINGS/tunnel.env" ] || before=$(. "$SETTINGS/tunnel.env"; echo "$ONTAGIO_KEY")
    find_addresses
    # A server with a public IPv4 address is found without Tailscale.
    if have tailscale || [ -z "$(tailscale_source)" ]; then want_tailscale=''; fi
    for a in $(echo "$ADDRESSES" | tr , ' '); do case "$a" in *:*) ;; *) private "$a" || want_tailscale='' ;; esac; done
    [ -z "$want_wazuh" ] || ! noted "wazuh $WAZUH" || want_wazuh=done

    echo
    echo "  Ontagio will now do this on $(hostname), and nothing else:"
    echo
    [ -z "$MISSING" ] || echo "   * install these packages of your system: $MISSING"
    [ -z "$want_tailscale" ] || echo "   * install Tailscale, a program of another company, so that Ontagio finds this device in any network. It needs a free account."
    echo "   * a WireGuard tunnel \"$TUNNEL\" that carries only the messages to Ontagio, on UDP port $PORT"
    ! ufw_on || echo "   * open UDP port $PORT in the firewall ufw"
    ! firewalld_on || echo "   * open UDP port $PORT in the firewall firewalld"
    echo "   * install the Ontagio agent in $OPT. It only reads: the sign-ins to this computer (SSH). You can add logs later in Ontagio."
    echo "     It sends only the kind of event, the time and the remote address. Never the text of a log, names, messages or passwords."
    [ "$want_wazuh" != yes ] || echo "   * install the Wazuh agent $WAZUH. It watches the files of the system and only reports; it cannot act (active response is off)."
    echo
    echo "  Your programs are not changed and not restarted. To undo everything: sudo ontagio-agent uninstall"
    echo
    ask "Go on?" || die "nothing was changed"

    mkdir -p "$SETTINGS" "$DATA"
    chmod 700 "$SETTINGS"
    chmod 711 "$DATA"
    install_packages
    WG_TOOL=$(command -v wg)
    [ -z "$want_tailscale" ] || install_tailscale
    sign_in_to_tailscale "$from"
    find_addresses
    case "$from" in "$OPT"/*) VERSION=$(readlink "$OPT/current"); put_icon ;; *)
        temp
        mkdir "$TEMP/new"
        for f in ontagio_agent.py install.sh install.ps1 linux macos wazuh; do cp -R "$from/$f" "$TEMP/new/"; done
        chown -R 0:0 "$TEMP/new"
        put_program ;;
    esac
    [ "$want_wazuh" != yes ] || load_wazuh
    [ -s "$SETTINGS/tunnel.key" ] || (umask 077; "$WG_TOOL" genkey > "$SETTINGS/tunnel.key")
    open_firewall
    temp
    "$PYTHON" -B "$OPT/current/ontagio_agent.py" code "$PORT" "$("$WG_TOOL" pubkey < "$SETTINGS/tunnel.key")" "$ADDRESSES" "$(services | paste -sd, -)" "$TEMP/call" || exit 1
    # Written by our own program, which has checked every value.
    . "$TEMP/call"
    [ -z "$before" ] || [ "$before" = "$ONTAGIO_KEY" ] || die "this device is already connected to another Ontagio. Remove that first: sudo ontagio-agent uninstall"
    [ -z "$WINDOW" ] || echo "@@called"
    say "Ontagio has called. Opening the tunnel."
    BIND=$MY_IP
    write_tunnel
    start_tunnel
    tries=${ONTAGIO_WAIT:-240}
    until reachable; do
        tries=$((tries - 1))
        [ "$tries" -gt 0 ] || die "the tunnel did not open. The page in Ontagio says why. Then: sudo ontagio-agent code"
        sleep 5
    done
    say "the tunnel works"
    add_log ssh
    [ -n "$want_wazuh" ] || WITH_WAZUH=''
    asked_key=$ONTAGIO_KEY
    finish
    [ -n "$WITH_WAZUH" ] || [ -z "$want_wazuh" ] || say "Wazuh is not running in Ontagio, so its agent waits here, switched off. When it runs there: sudo ontagio-agent code"
    [ -z "$WINDOW" ] || echo "@@done"
}

choose() {      # sets IDS: the given one, or all
    IDS=$(services)
    [ -n "$IDS" ] || die "no service is connected on this machine"
    [ -n "${1:-}" ] || return 0
    valid_id "$1" && [ -d "$DATA/$1" ] || die "there is no service $1 here. There are: $(echo "$IDS" | paste -sd' ' -)"
    IDS=$1
}

first_time() {          # ./install.sh in the cloned folder
    [ "$(id -u)" -ne 0 ] || { setup; return; }
    here=$(readlink -f "$0")
    if [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] && [ -z "${SSH_CONNECTION:-}" ] && find_python && can_window; then
        echo "ontagio: a window opens. Without a window: sudo $here"
        exec "$PYTHON" -B "$(dirname "$here")/linux/window.py" --start
    fi
    have sudo || need_root
    exec sudo "$here"
}

show_status() {
    need_root
    find_python || die "Python 3 is missing"
    choose "${1:-}"
    bad=0
    if read_tunnel; then
        name=$TUNNEL
        [ -z "$MAC" ] || name=$(cat "/var/run/wireguard/$TUNNEL.name" 2> /dev/null || :)
        seen=$(wg show "$name" latest-handshakes 2> /dev/null | awk '{print $2; exit}' || :)
        if [ -n "$seen" ] && [ "$seen" -gt 0 ] && [ $(($(date +%s) - seen)) -lt 240 ]; then echo "tunnel: works"
        else echo "tunnel: NO ANSWER from Ontagio. Is that computer on and online? It connects again by itself."; bad=1; fi
    fi
    for i in $IDS; do
        printf 'service %s: ' "$i"
        if is_active "$i"; then agent status "$i" || bad=1; else echo "THE AGENT IS NOT RUNNING"; bad=1; fi
    done
    exit $bad
}

update() {
    need_root
    find_python || die "Python 3 is missing"
    choose
    first=$(echo "$IDS" | head -n 1)
    URL=$(field "$DATA/$first/agent.json" url)
    BIND=$(field "$DATA/$first/agent.json" bind)
    reachable || die "Ontagio does not answer"
    new=$(field "$TEMP/version.json" version)
    sum=$(field "$TEMP/version.json" sha256)
    now=$(readlink "$OPT/current")
    say "version here: $now. Ontagio offers: $new"
    [ "$new" != "$now" ] || { say "nothing to do"; exit 0; }
    ask "Install $new?" || die "nothing was changed"
    install_program "$sum"
    for i in $IDS; do start_service "$i"; done
    say "updated to $VERSION. The old version stays in $OPT/$now."
}

uninstall() {
    need_root
    all=$(services)
    IDS=$all
    [ -z "${1:-}" ] || choose "$1"
    left=''
    for i in $all; do case " $(echo "$IDS" | paste -sd' ' -) " in *" $i "*) ;; *) left="$left $i" ;; esac; done
    if [ -n "$left" ]; then echo "This removes service $IDS from this machine. These stay:$left."
    else echo "This removes the Ontagio agent, its tunnel and all that this program installed."; fi
    echo "What Ontagio already knows stays in Ontagio. Your programs are not touched."
    ask "Go on?" || die "nothing was changed"
    for i in $IDS; do
        valid_id "$i" || continue
        if [ -n "$MAC" ]; then
            launchctl bootout "system/com.ontagio.agent.$i" 2> /dev/null || :
            rm -f -- "/Library/LaunchDaemons/com.ontagio.agent.${i:?}.plist"
        else
            systemctl disable -q --now "ontagio-agent@$i" 2> /dev/null || :
            rm -rf -- "/etc/systemd/system/ontagio-agent@${i:?}.service.d"
        fi
        rm -rf -- "/var/lib/ontagio-agent/${i:?}"
    done
    [ -z "$left" ] || { say "removed. The other services go on."; exit 0; }
    remove_wazuh
    ! noted tunnel || stop_tunnel
    sed -n 's/^ufw //p' "$SETTINGS/installed" 2> /dev/null | while read -r p; do ufw delete allow "$p/udp" > /dev/null; done
    sed -n 's/^firewalld //p' "$SETTINGS/installed" 2> /dev/null | while read -r p; do firewall-cmd -q --remove-port="$p/udp"; firewall-cmd -q --permanent --remove-port="$p/udp"; done
    [ -n "$MAC" ] || { rm -f -- /etc/systemd/system/ontagio-agent@.service; systemctl daemon-reload; }
    ! noted user || userdel ontagio-agent 2> /dev/null || :
    kept=$(sed -n 's/^package //p' "$SETTINGS/installed" 2> /dev/null | paste -sd' ' -)
    [ ! -L /usr/local/bin/ontagio-agent ] || rm -f -- /usr/local/bin/ontagio-agent
    take_icon
    rm -rf -- /etc/ontagio-agent /var/lib/ontagio-agent /opt/ontagio-agent
    say "removed."
    [ -z "$kept" ] || say "These packages were installed for Ontagio and stay, because other programs may use them by now: $kept"
}

case "${1:-}" in
    status) shift; show_status "$@" ;;
    test) shift; need_root; find_python || die "Python 3 is missing"; choose "${1:-}"; for i in $IDS; do agent test "$i"; done ;;
    update) shift; [ "${1:-}" != --yes ] || YES=yes; update ;;
    uninstall) shift; id=''; for a in "$@"; do if [ "$a" = --yes ]; then YES=yes; else id=$a; fi; done; uninstall "$id" ;;
    code|setup) shift; setup "$@" ;;
    window) ONTAGIO_WINDOW=yes WINDOW=yes; export ONTAGIO_WINDOW; exec 3<&0 < /dev/null; setup ;;
    --without-*|--yes) setup "$@" ;;
    --*) install_all "$@" ;;
    '') if [ -f "$0" ] && [ -z "$MAC" ] && [ ! -L "$0" ]; then first_time; else sed -n '2,13p' "$0" 2> /dev/null || :; exit 2; fi ;;
    *) if [ -f "$0" ]; then sed -n '2,13p' "$0"; else echo 'Use the command that Ontagio shows in "Connect a service".'; fi; exit 2 ;;
esac
