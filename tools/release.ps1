# Makes a release zip that anyone on Windows 11 can unpack and install: dist\release\Doxy-<date>-win64.zip
# Run in an ordinary PowerShell window:   & .\tools\release.ps1
# What goes in the zip: the app, the TUN service build (if there is one), the installer, a short README and the SHA-256 codes.
# Also bundled: Python, the Mullvad app and the mihomo core (see the parts section below).
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$stamp = Get-Date -Format 'yyyy.MM.dd'
$name = "Doxy-$stamp-win64"
$out = Join-Path $root 'dist\release'
$stage = Join-Path $out $name

Write-Host 'Running the tests first...'
Push-Location (Join-Path $root 'src')
& python -B -m unittest discover -s tests 2>&1 | Select-Object -Last 4
if ($LASTEXITCODE -ne 0) { Pop-Location; throw 'Tests failed. No release made.' }
Write-Host 'Building the app...'
& python build.py
if ($LASTEXITCODE -ne 0) { Pop-Location; throw 'The build failed.' }
Pop-Location

if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Force $stage | Out-Null
Copy-Item (Join-Path $root 'dist\Doxy.pyzw') $stage
$service = Join-Path $root 'tun\dist\droxy-tun.release.exe'
if (Test-Path -LiteralPath $service) { Copy-Item $service (Join-Path $stage 'droxy-tun.release.exe') }
Copy-Item (Join-Path $root 'tun\manage.ps1') (Join-Path $stage 'manage.ps1') -ErrorAction SilentlyContinue

# --- the parts Doxy depends on. Each comes from vendor\ if it is there, else from its official site. ---
# Every download must carry a valid Microsoft Authenticode signature from the expected publisher, or it is thrown away.
$vendor = Join-Path $root 'vendor'
New-Item -ItemType Directory -Force $vendor | Out-Null
function Get-Part($file, $url, $publisher) {
    $path = Join-Path $vendor $file
    if (-not (Test-Path -LiteralPath $path)) {
        Write-Host "Downloading $file from $url"
        Invoke-WebRequest -Uri $url -OutFile $path -UseBasicParsing
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $path
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notlike "*$publisher*") {
        Remove-Item -LiteralPath $path -Force
        throw "$file is not signed by $publisher (status: $($sig.Status)). Removed it."
    }
    Write-Host ("{0}: signed by {1}, SHA-256 {2}" -f $file, $publisher, (Get-FileHash $path -Algorithm SHA256).Hash)
    return $path
}
# Python (tkinter included) and the Mullvad VPN app
Copy-Item (Get-Part 'python-3.12.10-amd64.exe' 'https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe' 'Python Software Foundation') $stage
Copy-Item (Get-Part 'MullvadVPN-latest.exe' 'https://mullvad.net/download/app/exe/latest' 'Mullvad VPN') $stage
# the mihomo core: this PC's copy (Clash Verge's, or a vendor\mihomo.exe you placed there)
$core = @((Join-Path $vendor 'mihomo.exe'), "$env:ProgramFiles\Clash Verge\verge-mihomo.exe", "$env:LOCALAPPDATA\Doxy\core\mihomo.exe") |
    Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if ($core) {
    New-Item -ItemType Directory -Force (Join-Path $stage 'core') | Out-Null
    Copy-Item $core (Join-Path $stage 'core\mihomo.exe')
    Write-Host "Core included from: $core"
} else { Write-Host 'WARNING: no mihomo core found. Put mihomo.exe in vendor\ and run again.' }

Copy-Item (Join-Path $PSScriptRoot 'install-doxy.ps1') (Join-Path $stage 'install-doxy.ps1')
Copy-Item (Join-Path $root 'docs\USER_GUIDE.md') (Join-Path $stage 'USER_GUIDE.md') -ErrorAction SilentlyContinue

@"
DOXY  ($stamp)

1. Right-click install-doxy.ps1 and choose "Run with PowerShell".
   It installs Python if needed (run it a second time after that), puts Doxy in %LOCALAPPDATA%\Doxy,
   adds a Desktop shortcut, and offers the Mullvad VPN app and the TUN service.
2. The mihomo core is in the core folder and is copied for you. If Doxy says it cannot find the core,
   set its core path to %LOCALAPPDATA%\Doxy\core\mihomo.exe
3. The home relay checks need your own SSH key; the VPN switch needs the Mullvad app signed in.

Check the files were not changed on the way: compare SHA256SUMS.txt with
  Get-FileHash <file> -Algorithm SHA256
"@ | Set-Content -LiteralPath (Join-Path $stage 'README.txt') -Encoding UTF8

Get-ChildItem -LiteralPath $stage -File | Where-Object Name -ne 'SHA256SUMS.txt' | ForEach-Object {
    "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash, $_.Name
} | Set-Content -LiteralPath (Join-Path $stage 'SHA256SUMS.txt') -Encoding ASCII

$zip = Join-Path $out "$name.zip"
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Compress-Archive -Path $stage -DestinationPath $zip
Write-Host ''
Write-Host "Release ready: $zip"
Write-Host ("Zip code (SHA-256): " + (Get-FileHash $zip -Algorithm SHA256).Hash)
