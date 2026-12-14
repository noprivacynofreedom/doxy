# Builds a release and copies it to a USB stick, ready to install on the laptop.
# Run in an ordinary PowerShell window:   & .\tools\make-usb.ps1            (picks the removable drive)
#                                          & .\tools\make-usb.ps1 -Drive E:  (or name it)
# Put on the stick: the release zip, the unpacked folder, and mihomo.exe if this PC has one (so the laptop needs no download).
param([string]$Drive = '')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

& (Join-Path $PSScriptRoot 'release.ps1')
$zip = Get-ChildItem (Join-Path $root 'dist\release') -Filter 'Doxy-*-win64.zip' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $zip) { throw 'No release zip found.' }

if (-not $Drive) {
    $usb = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2')
    if ($usb.Count -eq 0) { throw 'No USB stick found. Plug it in, or pass -Drive E:' }
    if ($usb.Count -gt 1) { throw ('More than one removable drive (' + (($usb | ForEach-Object DeviceID) -join ', ') + '). Pass -Drive X:') }
    $Drive = $usb[0].DeviceID
}
$dest = Join-Path ($Drive.TrimEnd('\') + '\') 'Doxy'
Write-Host "Copying to $dest"
New-Item -ItemType Directory -Force $dest | Out-Null
Copy-Item $zip.FullName $dest -Force
Expand-Archive -LiteralPath $zip.FullName -DestinationPath $dest -Force
$folder = Join-Path $dest $zip.BaseName

# the mihomo core from this PC, if there is one, so the laptop does not need to download it
$core = @("$env:ProgramFiles\Clash Verge\verge-mihomo.exe", "$env:LOCALAPPDATA\Doxy\core\mihomo.exe") | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if ($core) {
    New-Item -ItemType Directory -Force (Join-Path $folder 'core') | Out-Null
    Copy-Item $core (Join-Path $folder 'core\mihomo.exe') -Force
    Write-Host "Included the core from: $core"
} else {
    Write-Host 'No mihomo core found on this PC. The laptop must download it (see README.txt).'
}
Write-Host ''
Write-Host "Done. On the laptop: open $Drive\Doxy\$($zip.BaseName), right-click install-doxy.ps1, Run with PowerShell."
