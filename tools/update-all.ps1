# One step: updates the Doxy app and, if its code changed, the TUN service. Run in an ORDINARY PowerShell window.
# Exit Doxy first (tray icon, Exit). Each Windows administrator prompt belongs to the service's own installer,
# which prints its SHA-256 and waits for a typed confirmation. Compare the code it prints with the one shown here.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$build = Join-Path $root 'tun\dist\droxy-tun.release.exe'
$installed = Join-Path $env:ProgramFiles 'Droxy\droxy-tun.exe'
$manage = Join-Path $root 'tun\manage.ps1'

& (Join-Path $PSScriptRoot 'apply-update.ps1')
if ($LASTEXITCODE -ne 0) { throw 'The app update did not finish. Fix that first.' }

if (-not (Test-Path -LiteralPath $build)) { Write-Host 'No new service build found. App updated only.'; exit 0 }
$new = (Get-FileHash -LiteralPath $build -Algorithm SHA256).Hash
Write-Host "Service build code: $new"
if (-not (Test-Path -LiteralPath $installed)) {
    Write-Host 'The service is not installed. Installing it now.'
} elseif ((Get-FileHash -LiteralPath $installed -Algorithm SHA256).Hash -eq $new) {
    Write-Host 'The installed service already matches this build. Nothing more to do.'
    exit 0
} else {
    Write-Host 'The installed service is older. Removing it, then installing the new one.'
    & $manage -Action uninstall
}
& $manage
Write-Host "Done. In the installer window the program code must be $new. Then open Doxy and press TUN."
