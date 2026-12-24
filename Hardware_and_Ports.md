# Know your dongle: the Quectel EC25-E

Everything in this repo was done with a cheap LTE USB dongle sold on AliExpress as a *"Q20X USB Wireless
Dongle"* (internal antenna). Under the plastic it is a **Quectel EC25-E** module. This page is how to confirm
you have the same thing and how to find its ports.

## Identity

```
ATI
Quectel
EC25
Revision: EC25EFAR06A09M4G
```

| | |
|---|---|
| Module | Quectel **EC25-E** (Cat 4 LTE) |
| Revision | `EC25EFAR06A09M4G` (firmware `EC25EFAR06A09M4G_01.001.01.001`) |
| Chipset | Qualcomm **MDM9607** — an ARM Cortex-A7 running Linux, next to a Hexagon modem DSP |
| USB | VID **`2C7C`**, PID **`0125`** (Quectel) |

The MDM9607 running a full Linux is the key fact that makes the
[root shell](Root_Shell_via_ADB.md) and [key extraction](Extracting_the_Stored_K_ASME.md) tricks possible.

### Radio bands (EC25-E variant)

- **LTE-FDD**: B1 / B3 / B5 / B7 / B8 / B20
- **LTE-TDD**: B38 / B40 / B41
- **WCDMA**: B1 / B5 / B8
- **GSM**: B3 / B8

Check yours with `AT+QCFG="band"` and the serving cell with `AT+QENG="servingcell"`.

## USB interfaces and COM ports

Plugged into Windows (Quectel NDIS driver), the dongle exposes one composite USB device with five functions:

| USB interface | Function | Windows device |
|---|---|---|
| `MI_00` | **DM / diagnostic** (Qualcomm DIAG) | "Quectel USB DM Port (COMxx)" |
| `MI_01` | **NMEA** (GPS) | "Quectel USB NMEA Port (COMxx)" |
| `MI_02` | **AT** command port | "Quectel USB AT Port (COMxx)" |
| `MI_03` | Modem (PPP) | "Quectel USB Modem Port" |
| `MI_04` | WWAN (RNDIS/ECM data) | "Quectel Wireless Ethernet Adapter" |

The two ports you use most here are **DM** (for DIAG capture) and **AT** (for commands).

> ⚠ **The COM numbers move.** They depend on which physical USB socket you use, and change again after the
> [ADB interface](Root_Shell_via_ADB.md) is enabled. On this machine they have been DM=COM8/AT=COM4,
> DM=COM12/AT=COM14, and DM=COM21/AT=COM5 at different times. **Never hard-code them** — read them from Device
> Manager, or let the tools auto-detect by the port *description* ("Quectel USB DM Port" / "AT Port"). The SCAT
> extcap and `start-capture.ps1` both auto-detect.

### Find them from PowerShell

```powershell
Get-PnpDevice -PresentOnly | Where-Object FriendlyName -match 'Quectel|ADB' |
  Select-Object FriendlyName, Status | Format-Table -AutoSize
```

### Talk to the AT port

Any serial terminal at **115200 8N1** works (PuTTY, `pyserial`, etc.). Useful first commands:

```
ATI                      module and firmware
AT+CPIN?                 SIM ready?
AT+CIMI                  IMSI (identifies the SIM/operator)
AT+CEREG=2              enable verbose registration URCs
AT+CEREG?                registration + TAC/cell
AT+QENG="servingcell"  band, EARFCN, PCI, RSRP/RSRQ/SINR
AT+CGPADDR               assigned IP address
AT+CLAC                  list every AT command the firmware accepts (see Hidden AT Commands)
```

## Drivers

Windows needs Quectel's USB driver for the composite device to enumerate as the ports above (the DM and AT
ports otherwise show as unknown devices). Install Quectel's Windows **LTE&5G USB driver** (NDIS). Linux
enumerates the ports with the in-tree `option` / `qmi_wwan` drivers out of the box.

## Where to go next

- Capture its traffic: [Live capture in Wireshark](Live_Capture_with_Wireshark.md)
- See the SIM exchange: [SIM sniffing from DIAG](SIM_Sniffing_from_DIAG.md)
- Get a root shell on its Linux: [Root shell via ADB](Root_Shell_via_ADB.md)
