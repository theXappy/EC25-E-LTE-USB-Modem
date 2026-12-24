<#
.SYNOPSIS
  Stream the Quectel EC25's Qualcomm DIAG logs into Wireshark using SCAT.

.DESCRIPTION
  SCAT reads the modem's DM (diagnostic) port and emits GSMTAP packets over UDP to
  127.0.0.1:4729 (user-plane IP on 47290). Wireshark captures them on the Npcap
  loopback adapter.

  Stop with Ctrl+C in this window. Ctrl+C (not closing the window) lets SCAT flush
  the -Save files; a forced kill leaves them empty.

.EXAMPLE
  .\start-capture.ps1 -Wireshark            # live view in Wireshark
  .\start-capture.ps1 -Wireshark -Save      # live view + pcap/qmdl in .\captures
  .\start-capture.ps1 -Layers rrc,nas       # signalling only
#>
param(
    [string]$Port = 'COM8',   # "Quectel USB DM Port" in Device Manager
    [string[]]$Layers = @('ip', 'nas', 'rrc', 'pdcp', 'rlc', 'mac'),
    [switch]$Wireshark,       # launch Wireshark on the loopback adapter
    [switch]$Save,            # also write .pcap and .qmdl to .\captures
    [switch]$Events           # include Qualcomm event reports (noisy)
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$scat = Join-Path $root '.venv\Scripts\scat.exe'
$ws = 'C:\Program Files\Wireshark\Wireshark.exe'

if (-not (Test-Path $scat)) { throw "SCAT not found at $scat. Run: python -m venv .venv; .venv\Scripts\pip install signalcat" }
if (-not ([System.IO.Ports.SerialPort]::GetPortNames() -contains $Port)) {
    throw "$Port not present. Check Device Manager for 'Quectel USB DM Port' and pass -Port COMx."
}

$scatArgs = @('-t', 'qc', '-s', $Port, '-L', ($Layers -join ','))
if ($Events) { $scatArgs += '--events' }
if ($Save) {
    $dir = Join-Path $root 'captures'
    New-Item -ItemType Directory -Force $dir | Out-Null
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $scatArgs += @('-F', (Join-Path $dir "ec25_$stamp.pcap"), '--qmdl', (Join-Path $dir "ec25_$stamp.qmdl"))
    Write-Host "Saving to $dir\ec25_$stamp.{pcap,qmdl}"
}

if ($Wireshark) {
    # GSMTAPv3 needs wireshark\scat.lua installed (see wireshark\README.md).
    # The heuristics decode SCAT's framed MAC/RLC/PDCP frames; try_heuristic_first is needed because scat.lua
    # binds port 47290 to IP, while this modem sends UMTS RLC there. All of this applies to this run only.
    if (-not (Test-Path 'C:\Program Files\Wireshark\plugins\scat.lua') -and -not (Test-Path "$env:APPDATA\Wireshark\plugins\scat.lua")) {
        Write-Warning 'scat.lua is not installed: GSMTAPv3 frames will show as "Unknown GSMTAP version (3)". See wireshark\README.md.'
    }
    Start-Process $ws -ArgumentList @(
        '-i', '\Device\NPF_Loopback', '-k',
        '-f', '"udp port 4729 or udp port 47290"',
        '-o', 'udp.try_heuristic_first:TRUE',
        '--enable-heuristic', 'rlc_udp',
        '--enable-heuristic', 'mac_lte_udp',
        '--enable-heuristic', 'rlc_lte_udp',
        '--enable-heuristic', 'pdcp_lte_udp'
    )
}

Write-Host "Starting SCAT on $Port (layers: $($Layers -join ',')). Diag init takes ~20 s. Ctrl+C to stop."
& $scat @scatArgs
