# Installs Doxy for the current Windows user. No administrator needed (the optional TUN service asks for it itself).
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$target = Join-Path $env:LOCALAPPDATA 'Doxy'

# the files must match the codes that came with them
$sums = Join-Path $here 'SHA256SUMS.txt'
if (Test-Path -LiteralPath $sums) {
    foreach ($line in Get-Content -LiteralPath $sums) {
        $hash, $file = $line -split '\s+', 2
        $path = Join-Path $here $file.Trim()
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $hash) { throw "$file does not match its code. Do not install; get a fresh copy." }
    }
    Write-Host 'File codes match.'
}

# Python 3 with tkinter: from the bundled installer, no internet needed
$python = Get-Command pythonw.exe -ErrorAction SilentlyContinue
if (-not $python) {
    $setup = Get-ChildItem -LiteralPath $here -Filter 'python-*-amd64.exe' | Select-Object -First 1
    if (-not $setup) { throw 'Python is missing and no installer is in this folder. Install Python 3.12 from python.org, then run this again.' }
    Write-Host 'Installing Python (for you only, with tkinter)...'
    Start-Process -Wait -FilePath $setup.FullName -ArgumentList '/passive', 'InstallAllUsers=0', 'PrependPath=1', 'Include_tcltk=1', 'Include_launcher=0'
    Write-Host 'Python installed. Close this window and run install-doxy.ps1 again.'
    exit 0
}
# the Mullvad VPN app (only if it is not there yet; it asks for administrator itself)
$mullvad = Get-ChildItem -LiteralPath $here -Filter 'MullvadVPN*.exe' | Select-Object -First 1
if ($mullvad -and -not (Test-Path "$env:ProgramFiles\Mullvad VPN\Mullvad VPN.exe")) {
    $answer = Read-Host 'Install the Mullvad VPN app too? (y/n)'
    if ($answer -eq 'y') { Start-Process -Wait -FilePath $mullvad.FullName }
}

New-Item -ItemType Directory -Force (Join-Path $target 'core') | Out-Null
Copy-Item (Join-Path $here 'Doxy.pyzw') $target -Force
$bundled = Join-Path $here 'core\mihomo.exe'      # the USB stick carries the core when the source PC had one
if (Test-Path -LiteralPath $bundled) { Copy-Item $bundled (Join-Path $target 'core\mihomo.exe') -Force }
& python (Join-Path $target 'Doxy.pyzw') --install      # makes the Desktop shortcut and its icon
Write-Host ''
Write-Host "Installed in $target"
if (-not (Test-Path (Join-Path $target 'core\mihomo.exe'))) {
    Write-Host 'One more step: put mihomo.exe in the core folder (see README.txt), then open Doxy from the Desktop.'
} else {
    Write-Host 'Open Doxy from the Desktop.'
}
# the TUN service (optional; it shows its own code and asks for administrator)
$service = Join-Path $here 'droxy-tun.release.exe'
if ((Test-Path $service) -and (Test-Path (Join-Path $here 'manage.ps1'))) {
    $answer = Read-Host 'Install the TUN service (captures every program)? (y/n)'
    if ($answer -eq 'y') { & (Join-Path $here 'manage.ps1') }
}
