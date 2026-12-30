# Connects this Windows computer to Ontagio, and looks after the connection later. PowerShell as administrator.
#
#   (first time)  the command that Ontagio shows in "Connect a service"
#   ontagio-agent status              is it sending, what waits, what was lost
#   ontagio-agent test [ID]           send one harmless test event
#   ontagio-agent update              the version that your Ontagio offers now
#   ontagio-agent uninstall [ID]      remove one service, or everything; only what this program installed
#
# It shows what it will change and asks first. It can be run again at any time. Works with Windows PowerShell 5.1.
param(
    [Parameter(Position = 0)][string]$Command = '', [Parameter(Position = 1)][string]$Id = '',
    [string]$Service, [string]$Token, [string]$Url, [string]$Sum, [string[]]$Log = @(), [string]$TunnelKey, [string]$TunnelIp, [string]$MyIp,
    [int]$Port = 0, [string]$Address, [switch]$Wazuh, [switch]$Yes, [int]$Wait = 240)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Opt = Join-Path $env:ProgramFiles 'OntagioAgent'               # the program
$Data = Join-Path $env:ProgramData 'OntagioAgent'               # for each service: its settings with the key, and the events that wait
$Installed = Join-Path $Data 'installed.txt'                    # what we added and must take away again
$WireGuard = Join-Path $env:ProgramFiles 'WireGuard'
$Python = Join-Path $Opt 'python\python.exe'
$Ossec = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
$Files = @{
    python = @{ url = 'https://www.python.org/ftp/python/3.13.17/python-3.13.17-embed-amd64.zip'; sum = '9e35319bffedab8b36ad44d8f377cb4f1733bcec257a0b6d04d94f01486ddb38' }
    wireguard = @{ url = 'https://download.wireguard.com/windows-client/wireguard-amd64-1.1.1.msi'; sum = '7bfed60ad61b785c914b38b61555a975488e1d3ec472dbfb2fcdf498fca75242'; signer = 'WireGuard LLC' }
    wazuh = @{ url = 'https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.12-1.msi'; sum = '771889b0e84b40cef96a4c68aa449ab383423f4950c876a74991fa5399da80ef'; signer = 'Wazuh' }
}

function Say($text) { Write-Host "ontagio: $text" }
function Ask($text) { if ($Yes) { return $true }; return (Read-Host "ontagio: $text [y/N]") -match '^(y|yes|s|si)$' }
function Noted($line) { return (Test-Path $Installed) -and (@(Get-Content $Installed) -contains $line) }
function Note($line) { if (-not (Noted $line)) { Add-Content -Path $Installed -Value $line -Encoding ASCII } }
function Sum256($file) { return (Get-FileHash -Algorithm SHA256 -Path $file).Hash.ToLower() }
function Services {
    if (-not (Test-Path $Data)) { return @() }
    return @(Get-ChildItem $Data -Directory | Where-Object { $_.Name -match '^\d+$' -and (Test-Path (Join-Path $_.FullName 'agent.json')) } | ForEach-Object { $_.Name })
}

function Need-Admin {
    $me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Open PowerShell as administrator (right click, "Run as administrator") and run the command again.' }
}

# Programs answer with a number; anything but 0 stops us.
function Run($program, [string[]]$with, [int[]]$good = @(0)) {
    $p = Start-Process -FilePath $program -ArgumentList $with -Wait -PassThru -WindowStyle Hidden
    if ($good -notcontains $p.ExitCode) { throw "$program ended with $($p.ExitCode)" }
}

function Download($name, $to) {
    $f = $Files[$name]
    (New-Object Net.WebClient).DownloadFile($f.url, $to)
    if ((Sum256 $to) -ne $f.sum) { throw "$name has a wrong checksum. It was not installed." }
    if ($f.ContainsKey('signer')) {
        $s = Get-AuthenticodeSignature $to
        if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notlike "*$($f.signer)*") { throw "$name has no valid signature of $($f.signer). It was not installed." }
    }
}

# From Ontagio, through the tunnel if there is one: the connection starts at our tunnel address, so it cannot leave another way.
function Get-FromOntagio($path, $file) {
    $r = [Net.HttpWebRequest]::Create($Url.TrimEnd('/') + $path)
    $r.Timeout = 6000; $r.AllowAutoRedirect = $false; $r.KeepAlive = $false
    if ($MyIp) {
        $r.Proxy = $null
        $own = [Net.IPAddress]::Parse($MyIp)
        $r.ServicePoint.BindIPEndPointDelegate = { param($point, $remote, $retries) if ($retries -gt 3) { throw 'the tunnel is down' }; New-Object Net.IPEndPoint($own, 0) }.GetNewClosure()
    }
    $answer = $r.GetResponse()
    try {
        if ([int]$answer.StatusCode -ne 200) { throw 'no answer' }
        $in = $answer.GetResponseStream(); $out = [IO.File]::Create($file)
        try { $in.CopyTo($out) } finally { $out.Dispose() }
    } finally { $answer.Dispose() }
}
function Reachable { try { Get-FromOntagio '/agent/version' (Join-Path $Temp 'version.json'); return $true } catch { return $false } }

function Private-Address($a) { return $a -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)' }
function Find-Addresses {
    $all = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^(127|169\.254)\.' -and $_.InterfaceAlias -notmatch '^(ontagio|vEthernet|Loopback)' } | ForEach-Object { $_.IPAddress })
    $public = @($all | Where-Object { -not (Private-Address $_) }); $near = @($all | Where-Object { Private-Address $_ })
    if ($public.Count -eq 0 -and -not $Yes) {
        $typed = (Read-Host "ontagio: I find no public address here. If you know one, type it.`n         If this computer is in the same home or office network as Ontagio, just press Enter") -replace '[^0-9a-fA-F:.]', ''
        if ($typed) { $public = @($typed) }
    }
    return (@($public) + @($near) | Select-Object -Unique -First 4) -join ','
}

function Connection-Code {
    $key = (Get-Content (Join-Path $Data 'tunnel.key') -Raw).Trim() | & (Join-Path $WireGuard 'wg.exe') pubkey
    $text = "ontagio~$Service~$key~$Port~$MyIp~$Address"
    $hash = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes($text))
    return $text + '~' + (($hash[0..3] | ForEach-Object { $_.ToString('x2') }) -join '')
}

# Only the system and administrators may look in: the keys are there.
function Protect($folder) {
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    Run 'icacls.exe' @("`"$folder`"", '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '/grant:r', '*S-1-5-32-544:(OI)(CI)F')
}
function Write-Text($file, $text) { [IO.File]::WriteAllText($file, $text, (New-Object Text.UTF8Encoding($false))) }

function Start-Tunnel {
    $keyFile = Join-Path $Data 'tunnel.key'
    if (-not (Test-Path $keyFile)) { Write-Text $keyFile (& (Join-Path $WireGuard 'wg.exe') genkey) }
    $conf = Join-Path $Data 'ontagio.conf'
    Write-Text $conf ("# Made by ontagio-agent. Only the address of Ontagio goes through this tunnel.`r`n[Interface]`r`nAddress = $MyIp/32`r`nListenPort = $Port`r`nPrivateKey = $((Get-Content $keyFile -Raw).Trim())`r`n" +
        "[Peer]`r`nPublicKey = $TunnelKey`r`nAllowedIPs = $TunnelIp/32`r`n")
    Write-Text (Join-Path $Data 'tunnel.json') (@{ key = $TunnelKey; ip = $TunnelIp; mine = $MyIp; port = $Port } | ConvertTo-Json -Compress)
    Note 'tunnel'
    if (Get-Service 'WireGuardTunnel$ontagio' -ErrorAction SilentlyContinue) { Run (Join-Path $WireGuard 'wireguard.exe') @('/uninstalltunnelservice', 'ontagio'); Start-Sleep 2 }
    Run (Join-Path $WireGuard 'wireguard.exe') @('/installtunnelservice', "`"$conf`"")
    Get-NetFirewallRule -Group 'Ontagio agent' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -DisplayName 'Ontagio tunnel' -Group 'Ontagio agent' -Direction Inbound -Protocol UDP -LocalPort $Port -Action Allow | Out-Null
    # Nobody can open a connection to this computer through the tunnel, not even Ontagio.
    New-NetFirewallRule -DisplayName 'Ontagio tunnel: nothing comes in' -Group 'Ontagio agent' -Direction Inbound -RemoteAddress $TunnelIp -Action Block | Out-Null
}

function Install-Program($wanted) {
    $bundle = Join-Path $Temp 'bundle.tar.gz'
    Get-FromOntagio '/agent/bundle' $bundle
    if ((Sum256 $bundle) -ne $wanted) { throw 'The program is not the one that the command names (its checksum is different). Ask Ontagio for a new command.' }
    New-Item -ItemType Directory -Force -Path $Opt | Out-Null
    if (-not (Test-Path $Python)) {
        $zip = Join-Path $Temp 'python.zip'
        Say 'loading Python (only for this agent; your system does not see it)'
        Download 'python' $zip
        Expand-Archive -Path $zip -DestinationPath (Join-Path $Opt 'python') -Force
    }
    $new = Join-Path $Temp 'new'
    New-Item -ItemType Directory -Force -Path $new | Out-Null
    & $Python -c "import sys, tarfile; tarfile.open(sys.argv[1]).extractall(sys.argv[2], filter='data')" $bundle $new
    if ($LASTEXITCODE -ne 0) { throw 'the archive is not complete' }
    foreach ($f in 'ontagio_agent.py', 'install.ps1') { Copy-Item (Join-Path $new $f) (Join-Path $Opt $f) -Force }
    Copy-Item (Join-Path $new 'wazuh\ossec.conf') (Join-Path $Opt 'ossec.conf') -Force
    Write-Text (Join-Path $Opt 'ontagio-agent.cmd') "@powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"%~dp0install.ps1`" %*`r`n"
    $path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    if (($path -split ';') -notcontains $Opt) { [Environment]::SetEnvironmentVariable('Path', ($path.TrimEnd(';') + ';' + $Opt), 'Machine') }
    if (($env:Path -split ';') -notcontains $Opt) { $env:Path += ";$Opt" }
}

function Agent($what, $id, $in) {
    $json = Join-Path $Data "$id\agent.json"
    $program = Join-Path $Opt 'ontagio_agent.py'
    if ($in) { $in | & $Python -B $program $what $json | Out-Host } else { & $Python -B $program $what $json | Out-Host }
}

function Start-Agent($id) {
    $name = "Ontagio agent $id"
    $action = New-ScheduledTaskAction -Execute $Python -Argument "-B `"$(Join-Path $Opt 'ontagio_agent.py')`" run `"$(Join-Path $Data "$id\agent.json")`""
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -Priority 8
    Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    Register-ScheduledTask -TaskName $name -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $set -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask -TaskName $name
}

function Write-Settings($id) {
    $logs = @()
    foreach ($l in $Log) {
        if ($l -eq 'ssh') {
            $logs += @{ system = 'windows'; parser = 'windows'; service = 'windows' }
            if (Get-WinEvent -ListLog 'OpenSSH/Operational' -ErrorAction SilentlyContinue) { $logs += @{ system = 'windows-ssh'; parser = 'ssh'; service = 'ssh' } }
            continue
        }
        $kind, $parser, $name = $l -split ':', 3
        if ($kind -notin 'file', 'docker' -or $parser -notin 'web', 'app', 'asterisk' -or -not $name) { throw "unknown log: $l" }
        $label = if ($kind -eq 'file') { [IO.Path]::GetFileNameWithoutExtension($name) } else { $name }
        $logs += @{ $kind = $name; parser = $parser; service = $label.Substring(0, [Math]::Min(60, $label.Length)) }
    }
    $c = @{ url = $Url; every_seconds = 15; logs = $logs; services = @(); destinations = @() }
    if ($MyIp) { $c.bind = $MyIp }
    Write-Text (Join-Path $Data "$id\agent.json") (ConvertTo-Json $c -Depth 5)
}

function Install-Wazuh {
    if ((Test-Path (Join-Path $Ossec 'ossec.conf')) -and -not (Noted 'wazuh')) { Say 'There is already a Wazuh agent here that we did not install. It stays as it is.'; return }
    if (-not (Noted 'wazuh')) {
        Say 'loading the Wazuh agent'
        $msi = Join-Path $Temp 'wazuh.msi'
        Download 'wazuh' $msi
        Note 'wazuh'
        Run 'msiexec.exe' @('/i', "`"$msi`"", '/qn', '/norestart') @(0, 3010)
    }
    $dirs = '    <directories realtime="yes">%WINDIR%/System32/drivers/etc,%WINDIR%/System32/Tasks,%PROGRAMDATA%/Microsoft/Windows/Start Menu/Programs/Startup</directories>'
    Write-Text (Join-Path $Ossec 'ossec.conf') ((Get-Content (Join-Path $Opt 'ossec.conf') -Raw).Replace('@ONTAGIO@', $TunnelIp).Replace('@NAME@', "ontagio-$MyIp").Replace('@DIRECTORIES@', $dirs).Replace('@EVERY@', '43200'))
    Restart-Service WazuhSvc
}

function Install-All {
    if ($Service -notmatch '^\d+$' -or -not $Token -or -not $Url -or $Sum.Length -ne 64 -or ($TunnelKey -and ($TunnelKey.Length -ne 44 -or -not $TunnelIp -or -not $MyIp))) {
        throw 'The command is not complete. Copy it again from Ontagio, with its button.'
    }
    if (-not [Environment]::Is64BitOperatingSystem -or $env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { throw 'Only Windows on 64-bit Intel and AMD processors is supported.' }
    $oldTunnel = $false
    if ($TunnelKey) {
        $known = Join-Path $Data 'tunnel.json'
        if (Test-Path $known) {
            $t = Get-Content $known -Raw | ConvertFrom-Json
            if ($t.key -ne $TunnelKey) { throw 'This computer already has a tunnel to another Ontagio. Remove it first: ontagio-agent uninstall' }
            $script:MyIp = $t.mine; $script:Port = $t.port; $script:TunnelIp = $t.ip; $oldTunnel = $true
        } elseif (-not $Port) {
            $used = @(Get-NetUDPEndpoint | ForEach-Object { $_.LocalPort })
            $script:Port = @(51820..51839 | Where-Object { $used -notcontains $_ })[0]
        }
    }
    $needWireGuard = $TunnelKey -and -not (Test-Path (Join-Path $WireGuard 'wg.exe'))
    Write-Host "`n  Ontagio will now do this on $env:COMPUTERNAME, and nothing else:`n"
    if ($needWireGuard) { Write-Host '   * install WireGuard 1.1.1 from wireguard.com' }
    if ($oldTunnel) { Write-Host '   * use the tunnel to Ontagio that this computer already has' }
    elseif ($TunnelKey) { Write-Host "   * a WireGuard tunnel `"ontagio`" that carries only the messages to Ontagio, and UDP port $Port open for it in the Windows firewall" }
    Write-Host "   * install the Ontagio agent, with its own Python, in $Opt. It runs in the background from the start of Windows. It only reads:"
    foreach ($l in $Log) { Write-Host ('       - ' + $(if ($l -eq 'ssh') { 'refused sign-ins to Windows and SSH' } else { ($l -split ':', 3)[2] })) }
    Write-Host '     It sends only the kind of event, the time and the remote address. Never the text of a log, names, messages or passwords.'
    if ($Wazuh) { Write-Host '   * install the Wazuh agent 4.14.12. It watches the files of the system and only reports; it cannot act (active response is off).' }
    Write-Host "`n  Your programs are not changed and not restarted. To undo everything: ontagio-agent uninstall`n"
    if (-not (Ask 'Go on?')) { throw 'Nothing was changed.' }

    Protect $Data
    if ($needWireGuard) {
        $msi = Join-Path $Temp 'wireguard.msi'
        Download 'wireguard' $msi
        Run 'msiexec.exe' @('/i', "`"$msi`"", 'DO_NOT_LAUNCH=1', '/qn', '/norestart') @(0, 3010)
        Note 'wireguard'
    }
    if ($TunnelKey) {
        if (-not $oldTunnel -or -not (Get-Service 'WireGuardTunnel$ontagio' -ErrorAction SilentlyContinue)) { Start-Tunnel }
        Start-Sleep 2
        if (-not (Reachable)) {
            if (-not $Address) { $script:Address = Find-Addresses }
            Write-Host "`n  Now copy this line and paste it in Ontagio:`n`n$(Connection-Code)`n"
            Say 'waiting for Ontagio to open the tunnel. Leave this window open; it goes on by itself.'
            $tries = $Wait
            while (-not (Reachable)) {
                $tries--
                if ($tries -le 0) { throw 'Ontagio did not come through. Look at the page in Ontagio: it says why. When that is solved, run the same command again.' }
                Start-Sleep 5
            }
        }
        Say 'the tunnel works'
    } elseif (-not (Reachable)) { throw "Ontagio does not answer at $Url. Check that this computer can open that address." }
    Install-Program $Sum
    $folder = Join-Path $Data $Service; $json = Join-Path $folder 'agent.json'; $before = Join-Path $folder 'agent.before.json'
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    if (Test-Path $json) { Copy-Item $json $before -Force }
    Write-Settings $Service
    Agent 'enroll' $Service $Token
    if ($LASTEXITCODE -ne 0) {
        if (Test-Path $before) { Move-Item $before $json -Force } else { Remove-Item -LiteralPath $json -Force }
        throw 'Not connected. The reason is above.'
    }
    if (Test-Path $before) { Remove-Item -LiteralPath $before -Force }
    Start-Agent $Service
    if ($Wazuh -and $TunnelKey) { Install-Wazuh }
    Agent 'test' $Service
    if ($LASTEXITCODE -ne 0) { throw 'The test event did not arrive. The reason is above.' }
    Write-Host ''
    Say 'DONE. This computer is connected. Ontagio shows it as connected.'
}

function Chosen {
    $all = @(Services)
    if ($all.Count -eq 0) { throw 'No service is connected on this computer.' }
    if (-not $Id) { return $all }
    if ($all -notcontains $Id) { throw "There is no service $Id here. There are: $all" }
    return @($Id)
}

function Uninstall-All {
    $all = @(Services); $ids = $all
    if ($Id) { $ids = @(Chosen) }
    $left = @($all | Where-Object { $ids -notcontains $_ })
    if ($left.Count) { Write-Host "This removes service $ids from this computer. These stay: $left." } else { Write-Host 'This removes the Ontagio agent, its tunnel and all that this program installed.' }
    Write-Host 'What Ontagio already knows stays in Ontagio. Your programs are not touched.'
    if (-not (Ask 'Go on?')) { throw 'Nothing was changed.' }
    foreach ($i in $ids) {
        Stop-ScheduledTask -TaskName "Ontagio agent $i" -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName "Ontagio agent $i" -Confirm:$false -ErrorAction SilentlyContinue
        Start-Sleep 1
        Remove-Item -LiteralPath (Join-Path $env:ProgramData "OntagioAgent\$i") -Recurse -Force
    }
    if ($left.Count) { Say 'removed. The other services go on.'; return }
    if (Noted 'wazuh') { Get-Package -Name 'Wazuh Agent' -ErrorAction SilentlyContinue | Uninstall-Package -Force | Out-Null }
    if (Noted 'tunnel') {
        if (Get-Service 'WireGuardTunnel$ontagio' -ErrorAction SilentlyContinue) { Run (Join-Path $WireGuard 'wireguard.exe') @('/uninstalltunnelservice', 'ontagio') }
        Get-NetFirewallRule -Group 'Ontagio agent' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    }
    if (Noted 'wireguard') { Say 'WireGuard was installed for Ontagio and stays, because you may use it by now. Remove it in "Installed apps" if not.' }
    $path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    [Environment]::SetEnvironmentVariable('Path', ((($path -split ';') | Where-Object { $_ -ne $Opt }) -join ';'), 'Machine')
    Remove-Item -LiteralPath (Join-Path $env:ProgramData 'OntagioAgent') -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $env:ProgramFiles 'OntagioAgent') -Recurse -Force -ErrorAction SilentlyContinue
    Say 'removed.'
}

$global:LASTEXITCODE = 0
$Temp = Join-Path ([IO.Path]::GetTempPath()) ('ontagio-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $Temp | Out-Null
try {
    Need-Admin
    switch ($Command) {
        'install' { Install-All }
        'status' {
            foreach ($i in Chosen) {
                Write-Host "service ${i}: " -NoNewline
                $task = Get-ScheduledTask -TaskName "Ontagio agent $i" -ErrorAction SilentlyContinue
                if ($task -and $task.State -eq 'Running') { Agent 'status' $i } else { Write-Host 'THE AGENT IS NOT RUNNING'; $global:LASTEXITCODE = 1 }
            }
        }
        'test' { foreach ($i in Chosen) { Agent 'test' $i } }
        'update' {
            $first = Get-Content (Join-Path $Data "$(@(Chosen)[0])\agent.json") -Raw | ConvertFrom-Json
            $Url = $first.url; $MyIp = if ($first.PSObject.Properties['bind']) { $first.bind } else { '' }
            if (-not (Reachable)) { throw 'Ontagio does not answer.' }
            $offer = Get-Content (Join-Path $Temp 'version.json') -Raw | ConvertFrom-Json
            $now = [regex]::Match((Get-Content (Join-Path $Opt 'ontagio_agent.py') -Raw), '(?m)^VERSION = "([0-9.]+)"').Groups[1].Value
            Say "version here: $now. Ontagio offers: $($offer.version)"
            if ($now -eq $offer.version) { Say 'nothing to do' }
            elseif (Ask "Install $($offer.version)?") { Install-Program $offer.sha256; foreach ($i in Chosen) { Start-Agent $i }; Say 'updated' }
        }
        'uninstall' { Uninstall-All }
        default { Write-Host 'ontagio-agent status | test [ID] | update | uninstall [ID]. To connect a service, use the command that Ontagio shows.' }
    }
} catch { Write-Host "ontagio: $($_.Exception.Message)" -ForegroundColor Red; $global:LASTEXITCODE = 1
} finally { Remove-Item -LiteralPath $Temp -Recurse -Force -ErrorAction SilentlyContinue }
