# Puts the freshly built dist\Doxy.pyzw in place and renames the old Droxy.* names. Exit Doxy first (tray icon, Exit).
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$new = Join-Path $root 'dist\Doxy.pyzw'
$app = Join-Path $root 'Doxy.pyzw'
$legacy = Join-Path $root 'Droxy.pyzw'        # the name before 2 December 2026
if (-not (Test-Path -LiteralPath $new)) { Write-Host 'Nothing to apply: dist\Doxy.pyzw is missing.'; exit 1 }
$running = Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' or Name='python.exe'" |
    Where-Object { $_.CommandLine -like "*$app*" -or $_.CommandLine -like "*$legacy*" }
if ($running) { Write-Host 'Doxy is still running. Right-click its tray icon, choose Exit, then run this again.'; exit 1 }
New-Item -ItemType Directory -Force (Join-Path $root '_old\unused') | Out-Null
foreach ($old in $app, $legacy) {
    if (Test-Path -LiteralPath $old) {      # to go back, copy it over Doxy.pyzw
        Copy-Item -LiteralPath $old -Destination (Join-Path $root '_old\Doxy.last.pyzw') -Force
        break
    }
}
Copy-Item -LiteralPath $new -Destination $app -Force
if ((Get-FileHash $new).Hash -ne (Get-FileHash $app).Hash) { Write-Host 'The copy did not match.'; exit 1 }
if (Test-Path -LiteralPath $legacy) { Move-Item -LiteralPath $legacy -Destination (Join-Path $root '_old\unused\Droxy.pyzw') -Force }
# new Desktop shortcut named Doxy, with its icon kept under data\icons; the old Droxy shortcut is removed
& python $app --install
$desktop = [Environment]::GetFolderPath('Desktop')
$old = Join-Path $desktop 'Droxy.lnk'
if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Force }
$link = Join-Path $desktop 'Doxy.lnk'
$icon = (New-Object -ComObject WScript.Shell).CreateShortcut($link).IconLocation
if ($icon -like '*\data\icons\*') {
    # the old icon files at the top level are no longer used
    foreach ($pattern in 'droxy*.ico', 'doxy*.ico') {
        Get-ChildItem -LiteralPath $root -Filter $pattern -File |
            Move-Item -Destination (Join-Path $root '_old\unused') -Force
    }
}
Write-Host 'Updated. Open Doxy from your shortcut.'
