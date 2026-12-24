<div align="center">

<img src="img/dongle.png" alt="EC25-E LTE USB dongle" width="480">

# 📡 EC25-E LTE USB Modem — Research & Tools

**Reverse-engineering, sniffing and decrypting a cheap Quectel EC25-E 4G dongle from AliExpress.**

Live Wireshark capture · SIM sniffing with no logic analyzer · full LTE key derivation and NAS/RRC
decryption · a root shell on the modem's Linux · and reading the stored K_ASME straight out of the modem.

</div>

---

## Intro

This is a teardown-in-software of a ~$20 LTE USB dongle sold on AliExpress as a *"Q20X USB Wireless Dongle"*.
Inside it is a **Quectel EC25-E** on a **Qualcomm MDM9607** — an ARM Cortex-A7 running Linux beside a Hexagon
modem DSP.

```
ATI
Quectel
EC25
Revision: EC25EFAR06A09M4G
```

- **SoC:** Qualcomm MDM9607 (Linux AP + Hexagon modem)
- **USB:** VID `2C7C`, PID `0125`
- **Interfaces:** DM (DIAG) · AT · NMEA · Modem (PPP) · WWAN (RNDIS)

Starting from the DM port's Qualcomm DIAG stream, these guides build all the way up to **decrypting the LTE
air-interface signalling** of your own connection — and then go *below* the modem to a root shell and the raw
stored keys. Everything is reproducible with free tools (Wireshark + SCAT + Python) and the scripts in
[`tools/`](tools).

> 🔐 **Scope & ethics.** This is for understanding *your own* device and *your own* SIM/traffic. Captures, RAM
> dumps and the key store contain live secrets (your K_ASME, IMSI, CK/IK) — this repo ships **none** of them, and
> neither should you. Don't use any of this against networks, SIMs or devices that aren't yours.

---

## 📖 Guides

### 🧭 Start here
1. [Know your dongle: hardware & ports](Hardware_and_Ports.md) — identify the EC25-E, its USB interfaces, the
   (moving) COM ports, drivers, and first AT commands.

### 📡 Capture & decode
2. [Live DIAG capture in Wireshark](Live_Capture_with_Wireshark.md) — a one-click Wireshark **extcap** that
   streams the modem's RRC/NAS/IP/SIM logs, with a toolbar (re-attach, radio, AT, Force AKA, NV keys).
3. [Sniff the SIM card from DIAG](SIM_Sniffing_from_DIAG.md) — decode every SIM APDU (RAND/AUTN, RES, **CK/IK**)
   from the modem's own log — **no logic analyzer**, validated byte-for-byte against hardware.
4. [Derive LTE keys & decrypt NAS/RRC](LTE_Key_Derivation_and_Decryption.md) — a pure-Lua Wireshark plugin that
   builds the whole key hierarchy (K_ASME → NAS / K_eNB / RRC / UP), verifies every integrity MAC, and
   deciphers NAS.

### 🔑 Getting the keys
5. [Force the network to authenticate (AKA on demand)](Forcing_Authentication_AKA.md) — make the network run a
   fresh authentication so a capture carries its own keys.
6. [Read the stored K_ASME from the modem](Extracting_the_Stored_K_ASME.md) — decrypt **without any AKA**: pull
   the stored EPS context out of modem NV with one hidden AT command (found via a modem RAM dump).

### 🐧 Into the modem's Linux
7. [Root shell via ADB](Root_Shell_via_ADB.md) — unlock ADB from the `AT+QADBKEY` challenge, then turn
   unauthenticated root file access into a full root shell.
8. [Hidden & unusual AT commands](Hidden_AT_Commands.md) — `AT+CLAC` dump, the genuinely hidden `AT+QNVFR`
   (read modem NV files), the `usbcfg` ADB switch, and the flash/fastboot commands.

### 📓 Reference
9. [What the DIAG logs truncate](DIAG_Logging_Limits.md) — which layers are complete and which the firmware cuts
   short, so you don't chase payloads that aren't there.

---

## 🧰 What's in `tools/`

| Path | What |
|---|---|
| [`tools/extcap/`](tools/extcap) | Wireshark extcap: `scat_extcap.py` (SCAT-based DIAG capture + SIM decode + Force-AKA + NV-keys), `install.ps1`, launcher |
| [`tools/wireshark/`](tools/wireshark) | `lte_keys.lua` (key derivation + decrypt), `scat.lua` (GSMTAPv3) |
| [`tools/modem/`](tools/modem) | `qadb.py` (ADB unlock code), `syncpush.py` (mode-preserving adb push), `diag_crash.py`, `find_kasme.py`, `ctx_layout.py`, `qnvfr_ctx.py` |
| [`tools/start-capture.ps1`](tools/start-capture.ps1) | command-line SCAT + Wireshark launcher |
| [`modem_backup/`](modem_backup) | the original `/system/bin/sh` from the modem, for reverting the root-shell change |

## ⚡ Quick start

```powershell
# 1. Python with SCAT
python -m venv .venv
.\.venv\Scripts\pip install signalcat pyserial
setx SCAT_PYTHON "$PWD\.venv\Scripts\python.exe"

# 2. Install the Wireshark bits
.\tools\extcap\install.ps1
Copy-Item .\tools\wireshark\lte_keys.lua "$env:APPDATA\Wireshark\plugins\"
Copy-Item .\tools\wireshark\scat.lua     "$env:APPDATA\Wireshark\plugins\"

# 3. In Wireshark: Capture > Refresh Interfaces, then start "Qualcomm DIAG (SCAT)"
```

Then follow [Live capture](Live_Capture_with_Wireshark.md) → [Key derivation](LTE_Key_Derivation_and_Decryption.md).

## 🙏 Credits & related work

- [**SCAT**](https://github.com/fgsect/scat) by fgsect — the Qualcomm DIAG parser everything here builds on.
- [**QCSuper**](https://github.com/P1sec/QCSuper) by P1sec — another great DIAG-to-Wireshark tool.
- **Quectel** — for the EC25 and its AT manuals.
- Sibling project: [**theXappy/UZ801-LTE-USB-MODEM**](https://github.com/theXappy/UZ801-LTE-USB-MODEM) — the same
  idea on the MSM8916-based UZ801 dongle.
- Key derivation follows **3GPP TS 33.401**; the crypto is checked against FIPS-197, RFC 4231, RFC 4493 and the
  33.401 test vectors.

## License

[MIT](LICENSE). The tools are provided as-is for research on your own equipment.
