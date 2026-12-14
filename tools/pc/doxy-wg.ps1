<#
Doxy: PC to home relay WireGuard tunnel, with failsafes.
  doxy-wg.ps1 up       pre-flight, then switch the whole PC through the home relay (asks for admin by itself)
  doxy-wg.ps1 down     remove the tunnel and the watchdog; the PC is direct again
  doxy-wg.ps1 status   is it up, last handshake, what address the internet sees
Failsafes:
  1. Pre-flight: a safe split tunnel (only 10.10.0.1) must handshake before the full tunnel is touched.
  2. After switching, the internet is tested THROUGH the tunnel. If it does not work, the script removes it.
  3. A watchdog (scheduled task, runs as SYSTEM, also after a reboot) pings the home relay's tunnel address every 5 seconds.
     By default the tunnel stays in place (fail closed): nothing leaves the PC until the home relay answers or you run down.
     Use  up -FailOpen  to have it removed after about 40 seconds of silence, so the PC goes direct again.
  4. Config lives in C:\ProgramData\DoxyWG (SYSTEM + Administrators only), never in WireGuard's own folder
     (its manager deletes files placed there). Keys are never printed or logged.
#>
param(
    [Parameter(Position = 0)][ValidateSet('up', 'down', 'status', 'watchdog')][string]$Cmd = 'status',
    [switch]$FailOpen,
    [switch]$Elevated          # set by the script itself on its one re-launch; stops any relaunch loop
)

$ErrorActionPreference = 'Continue'
$wgdir = 'C:\Program Files\WireGuard'
$dir = 'C:\ProgramData\DoxyWG'
$src = Join-Path $env:USERPROFILE 'doxy-pc.conf'      # what tools\homerelay\setup-wireguard.sh gives you
$full = "$dir\doxy-homerelay.conf"
$test = "$dir\doxytest.conf"
$flag = "$dir\failclosed.flag"
$log = "$dir\doxy-wg.log"
$task = 'DoxyWGWatchdog'
$HomeRelayTunnel = '10.10.0.1'

function Log($m) { "$(Get-Date -Format 's') $m" | Add-Content $log; Write-Host $m }

function Test-Admin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Uninstall-Tunnels {
    foreach ($n in 'doxy-homerelay', 'doxytest') {
        & "$wgdir\wireguard.exe" /uninstalltunnelservice $n 2>&1 | Out-Null
    }
    Start-Sleep -Seconds 2
}

function Wait-Handshake($name, $seconds) {
    for ($i = 0; $i -lt [math]::Ceiling($seconds / 2); $i++) {
        ping.exe -n 1 -w 1000 $HomeRelayTunnel | Out-Null
        $s = & "$wgdir\wg.exe" show $name 2>&1 | Out-String
        if ($s -match 'latest handshake') { return $true }
        Start-Sleep -Seconds 1
    }
    return $false
}

function Restore-Droxy {
    if (Test-Path "$dir\droxy-tun.stopped") {
        Start-Service droxy-tun -ErrorAction SilentlyContinue
        Remove-Item "$dir\droxy-tun.stopped" -Force -ErrorAction SilentlyContinue
        Log 'put the Doxy TUN service back as it was'
    }
}

function home relay-Answers { (ping.exe -n 1 -w 1500 $HomeRelayTunnel | Out-String) -match 'Reply from' }

if ($Cmd -ne 'watchdog' -and -not (Test-Admin)) {
    if ($Elevated) {
        # already the one re-launch and still not an administrator: stop here, never spawn another window
        "$(Get-Date -Format s) not an administrator after the re-launch; giving up" | Add-Content "$env:TEMP\doxy-wg-elevate.log"
        return
    }
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", $Cmd, '-Elevated')
    if ($FailOpen) { $a += '-FailOpen' }
    Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -ArgumentList $a -Wait
    return
}

New-Item -ItemType Directory -Force $dir | Out-Null
icacls $dir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
Log "start: cmd=$Cmd admin=$(Test-Admin) failopen=$FailOpen"

switch ($Cmd) {

    'up' {
        if (-not (Test-Path "$wgdir\wireguard.exe")) { Log 'FAIL: WireGuard for Windows is not installed (winget install WireGuard.WireGuard).'; break }
        if (Test-Path $src) {
            Copy-Item $src $full -Force
            Remove-Item $src -Force
            Log 'config moved from your user folder into the protected folder'
        }
        if (-not (Test-Path $full)) { Log "FAIL: no config. Run tools\homerelay\setup-wireguard.sh on the home relay and copy doxy-pc.conf to $src."; break }

        # Never remove a tunnel that is already there: a fail-closed one is what is blocking the direct route.
        if (Get-Service 'WireGuardTunnel$doxy-homerelay' -ErrorAction SilentlyContinue) {
            Log 'FAIL: the tunnel is already installed. Run down first. Nothing was changed.'
            break
        }

        # Doxy's own TUN (adapter "Droxy", DNS 198.18.0.2) cannot share the PC with this tunnel. Stop it, remember it,
        # and put it back if anything below fails or on `down`.
        $dt = Get-Service droxy-tun -ErrorAction SilentlyContinue
        if ($dt -and $dt.Status -eq 'Running') {
            Stop-Service droxy-tun -Force -ErrorAction SilentlyContinue
            'stopped' | Set-Content "$dir\droxy-tun.stopped"
            Log 'stopped the Doxy TUN service (it conflicts with this tunnel)'
            Start-Sleep -Seconds 3
        }
        Uninstall-Tunnels
        # 1. pre-flight on a split tunnel: only the home relay's tunnel address moves, internet and SSH untouched
        Get-Content $full | Where-Object { $_ -notmatch '^\s*DNS\s*=' } |
            ForEach-Object { if ($_ -match '^\s*AllowedIPs\s*=') { "AllowedIPs = $HomeRelayTunnel/32" } else { $_ } } |
            Set-Content $test -Encoding ascii
        & "$wgdir\wireguard.exe" /installtunnelservice $test
        $ok = Wait-Handshake 'doxytest' 30
        $pingOk = $ok -and (home relay-Answers)
        & "$wgdir\wireguard.exe" /uninstalltunnelservice doxytest 2>&1 | Out-Null
        Remove-Item $test -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        if (-not $pingOk) { Restore-Droxy; Log 'PRE-FLIGHT FAILED: no handshake with the home relay. Nothing was changed; your internet is as it was.'; break }
        Log 'pre-flight passed (handshake and ping through the safe tunnel)'

        # 2. the real tunnel, tested before it is trusted
        & "$wgdir\wireguard.exe" /installtunnelservice $full
        $up = Wait-Handshake 'doxy-homerelay' 25
        $web = $false
        if ($up) {
            $code = & curl.exe -s -m 10 -o NUL -w '%{http_code}' https://www.gstatic.com/generate_204 2>&1
            $web = ($code -eq '204')
        }
        if (-not ($up -and $web)) {
            Log 'TUNNEL TEST FAILED (no handshake or no internet through it). Removing it; internet restored.'
            Uninstall-Tunnels
            Restore-Droxy
            break
        }

        # 3. watchdog
        if (-not $FailOpen) { 'closed' | Set-Content $flag } else { Remove-Item $flag -Force -ErrorAction SilentlyContinue }
        Copy-Item $PSCommandPath "$dir\doxy-wg.ps1" -Force
        Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$dir\doxy-wg.ps1`" watchdog"
        $trigger = New-ScheduledTaskTrigger -AtStartup
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Principal $principal -Settings $settings | Out-Null
        Start-ScheduledTask -TaskName $task
        $mode = if ($FailOpen) { 'fail OPEN (removes itself after about 40 s without the home relay)' } else { 'fail CLOSED (stays blocked if the home relay dies)' }
        Log "UP. Whole PC goes through the home relay. Watchdog on: $mode."
        $ip = & curl.exe -s -m 8 https://ifconfig.me 2>&1
        Log "the internet now sees: $ip"
    }

    'down' {
        Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
        Uninstall-Tunnels
        Restore-Droxy
        Log 'DOWN. Tunnel and watchdog removed. The PC is direct again.'
    }

    'status' {
        $svc = Get-Service 'WireGuardTunnel$doxy-homerelay' -ErrorAction SilentlyContinue
        Write-Host "tunnel service : $(if ($svc) { $svc.Status } else { 'not installed' })"
        if ($svc) {
            $s = & "$wgdir\wg.exe" show doxy-homerelay 2>&1 | Out-String
            ($s -split "`n" | Where-Object { $_ -match 'latest handshake|transfer|endpoint' }) | ForEach-Object { Write-Host $_.Trim() }
        }
        Write-Host "watchdog       : $((Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue).State)"
        Write-Host "Home relay answers     : $(home relay-Answers)"
        Write-Host "internet sees  : $(& curl.exe -s -m 8 https://ifconfig.me 2>&1)"
    }

    'watchdog' {
        $bad = 0
        Start-Sleep -Seconds 40                      # grace period after boot or start
        while ($true) {
            Start-Sleep -Seconds 5
            $svc = Get-Service 'WireGuardTunnel$doxy-homerelay' -ErrorAction SilentlyContinue
            if (-not $svc) { $bad = 0; continue }
            if ($svc.Status -ne 'Running') {         # a stopped tunnel blocks nothing: bring it back
                if (Test-Path $flag) { Start-Service $svc.Name -ErrorAction SilentlyContinue }
                $bad = 0; continue
            }
            if (home relay-Answers) { $bad = 0; continue }
            $bad++
            if ($bad -ge 6) {                        # 6 misses x about 6.5 s = about 40 s
                if (Test-Path $flag) { "$(Get-Date -Format s) home relay silent; staying closed (fail-closed mode)" | Add-Content $log; $bad = 0; continue }
                & "$wgdir\wireguard.exe" /uninstalltunnelservice doxy-homerelay 2>&1 | Out-Null
                "$(Get-Date -Format s) home relay silent for 40 s: tunnel removed, PC is direct again" | Add-Content $log
                msg.exe * /time:60 'Doxy tunnel lost the home relay. Removed it so your internet works again (direct). Run doxy-wg.ps1 up when the home relay is back.' 2>&1 | Out-Null
                $bad = 0
            }
        }
    }
}

# a readable copy of the log (it holds no keys) next to your files, since the real one sits in the protected folder
if (Test-Path $log) { Copy-Item $log (Join-Path $env:USERPROFILE 'doxy-wg.log') -Force -ErrorAction SilentlyContinue }
