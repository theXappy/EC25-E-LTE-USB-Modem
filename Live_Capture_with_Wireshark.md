# Live DIAG capture in Wireshark (SCAT extcap)

The EC25's **DM (diagnostic) port** streams the modem's internal Qualcomm DIAG logs — RRC, NAS, the SIM I/O
line, the user-plane IP, and more. This repo ships a Wireshark **extcap** that turns that stream into a live
capture interface: pick it in Wireshark and decoded packets flow straight in. No loopback adapter, no
command-line flags.

It is built on [SCAT](https://github.com/fgsect/scat) (Signal Capture And Trace) by fgsect, which does the
actual DIAG parsing.

## Prerequisites

1. **Python 3** with SCAT and pyserial:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\pip install signalcat pyserial
   ```
2. **Wireshark** (3.6+). The L2 heuristics it needs are on by default.
3. Tell the extcap which Python to use (the one with SCAT). Either put it on `PATH`, or set once:
   ```powershell
   setx SCAT_PYTHON "C:\path\to\.venv\Scripts\python.exe"
   ```
   (The launcher [`tools/extcap/scat_extcap.bat`](tools/extcap/scat_extcap.bat) reads `SCAT_PYTHON`, else falls
   back to `python` on PATH.)
4. Optional but recommended: install [`tools/wireshark/scat.lua`](tools/wireshark/scat.lua) for GSMTAPv3 — see
   [LTE key derivation](LTE_Key_Derivation_and_Decryption.md#companion-scatlua) for the one-liner.

## Install the extcap

```powershell
.\tools\extcap\install.ps1
```

This copies `scat_extcap.py` and `scat_extcap.bat` into `%APPDATA%\Wireshark\extcap` (no admin needed). Re-run
after editing the script, then **Capture → Refresh Interfaces** in Wireshark.

## Use

1. Close anything else holding the DM port (standalone `scat`, QWinLog, QXDM, another capture).
2. In Wireshark, double-click **Qualcomm DIAG (SCAT)** to start, or click the ⚙ to set options first. Capture
   begins ~20 s later, once SCAT has set up the modem's logging.
3. Turn on **View → Interface Toolbars → Qualcomm DIAG (SCAT)** for the control buttons:

| Button | Action |
|---|---|
| **Re-attach** | `AT+CFUN=0`, wait 3 s, `AT+CFUN=1` — captures a full detach + attach |
| **Force AKA** | makes the network authenticate so the capture carries its own keys (~95 s) — see [Forcing AKA](Forcing_Authentication_AKA.md) |
| **NV keys** | reads the stored K_ASME from modem NV right now and injects it — see [Extracting the K_ASME](Extracting_the_Stored_K_ASME.md) |
| **Radio off / on** | `AT+CFUN=0` / `AT+CFUN=1` |
| **AT** | type any AT command; the reply shows in the status bar + Log |
| **Log** | SCAT console output + AT replies (also at `%TEMP%\scat_extcap\last_capture.log`) |

### Options

| Option | Default | Notes |
|---|---|---|
| DM port | Auto-detect | first port described "DM Port"/"Diagnostic" |
| AT port | Auto-detect | the AT port of the same USB device (toolbar only) |
| Layers | ip, nas, rrc, pdcp, rlc, mac | same as SCAT `-L` |
| Qualcomm events / debug messages | off | SCAT `--events` / `--msgs` (noisy) |
| GSMTAPv3 for 2G/3G/4G | off | SCAT `-3`; needs `scat.lua` |
| Skip SIM APDUs | off | by default the SIM I/O log is decoded to APDU packets — see [SIM sniffing](SIM_Sniffing_from_DIAG.md) |
| Force AKA at capture start | off | run the Force-AKA recipe once, ~10 s in |
| Don't read NV keys | off | by default the stored EPS context is read from NV and injected |
| Also save raw QMDL to | (none) | raw DIAG stream, re-parse later with `scat -t qc -d file.qmdl` |

## Packet layout

Packets are written as Ethernet/IPv4/UDP, the way SCAT's own pcap writer does:

| UDP port | Content | Decoded by |
|---|---|---|
| 4729 | GSMTAP: RRC, NAS, LTE MAC, events, SIM APDUs/ATR | Wireshark GSMTAP + `scat.lua` |
| 47290 | User-plane IP | `scat.lua` (binds 47290 to IP) |
| 47291 | Framed UMTS RLC / LTE RLC / LTE PDCP / LTE MAC | `rlc_udp`, `rlc_lte_udp`, `pdcp_lte_udp`, `mac_lte_udp` heuristics |

SCAT normally sends the framed L2 frames to 47290 alongside IP; the extcap moves them to 47291 so they don't
clash with scat.lua's IP binding. The four heuristics must be enabled under **Analyze → Enabled Protocols**
(they are, by default).

## Unplug / re-plug resilience

You can unplug the modem mid-capture. The extcap notices the DM port vanish, writes a marker, shows
"modem disconnected… waiting", and polls for it to return. With **DM port = Auto-detect** it re-attaches even
if the COM number changed, re-initialises DIAG (~20 s), writes a "reconnected" marker, and continues. Find the
markers with `gsmtap_log.subsys == "extcap"`.

A freshly re-plugged modem usually registers before the ~20 s DIAG re-init finishes, so that first registration
is missed — press **Re-attach** once the status bar says "capturing" to record a full one.

## Expected warning

`Unexpected PDCP Cipher Data Subpacket version 3` repeats throughout — SCAT 2.1.2 can't parse this firmware's
data-bearer PDCP log format, so those PDUs are skipped. Nothing readable is lost: the modem logs only ~4 bytes
of each data-bearer PDU anyway (see [DIAG logging limits](DIAG_Logging_Limits.md)).

## Command-line alternative

[`tools/start-capture.ps1`](tools/start-capture.ps1) runs SCAT directly and opens Wireshark on the loopback
adapter, for when you want SCAT's raw behaviour:

```powershell
.\tools\start-capture.ps1 -Wireshark            # live view
.\tools\start-capture.ps1 -Wireshark -Save      # live view + pcap/qmdl
.\tools\start-capture.ps1 -Layers rrc,nas       # signalling only
```

> **Privacy:** captures of your own traffic contain your IMSI, and — with NV keys or Force AKA — your live
> K_ASME. Treat capture files as secret; this repo ships none for that reason.
