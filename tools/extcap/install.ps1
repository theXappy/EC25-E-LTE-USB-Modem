# Installs the SCAT extcap into Wireshark's personal extcap folder (no admin needed).
# Re-run after editing scat_extcap.py. Restart Wireshark (or Capture > Refresh Interfaces) afterwards.
$ErrorActionPreference = 'Stop'
$dst = Join-Path $env:APPDATA 'Wireshark\extcap'
New-Item -ItemType Directory -Force $dst | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'scat_extcap.py'), (Join-Path $PSScriptRoot 'scat_extcap.bat') $dst -Force
Write-Host "Installed to $dst"
& 'C:\Program Files\Wireshark\tshark.exe' -D | Select-String 'scat'
