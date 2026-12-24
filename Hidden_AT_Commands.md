# Hidden & unusual AT commands

Beyond the documented AT set, Quectel firmware carries a large number of vendor commands — and at least one
genuinely **hidden** command (`AT+QNVFR`) that isn't even advertised but works and bypasses a DIAG restriction.
This page lists what's there and what's useful.

> ⚠ Several of these write flash, repartition, or crash the modem. Read-only exploration is safe; anything that
> writes (`+QNVFW`, `+QFDISK`, `+QMKFS`, `+QNAND`, `+QFASTBOOT`, `usbcfg` changes) can brick or wipe the device.
> Back up first and know how to recover.

## List what your firmware accepts

```
AT+CLAC          list every registered AT command
AT$QCCLAC        the $QC-prefixed list
```

On `EC25EFAR06A09M4G` that is **230 commands**, 142 of them Quectel-specific (`+Q…` / `$QC…`).

## The genuinely hidden one: `AT+QNVFR`

`AT+QNVFR` and its write twin `AT+QNVFW` **do not appear in `AT+CLAC`** on this firmware, yet they work. They
read/write the modem's EFS (non-volatile) files and **bypass the DIAG block** on `/nvm`:

```
AT+QNVFR="/nvm/alpha/modem/nas/lte_nas_emm_eps_native_context"
+QNVFR: <hex>        the 44-byte stored EPS security context (incl. K_ASME)
OK
```

This is the command behind [Extracting the stored K_ASME](Extracting_the_Stored_K_ASME.md). It reads files
under two trees:

- `/nvm/alpha/<...>` — **named** EFS items (e.g. `.../modem/nas/lte_nas_emm_eps_native_context`,
  `.../modem/nas/lte_nas_eps_loci`).
- `/nvm/num/<id>` — **numbered** NV items. Sparse: on this unit 919 of ids 0–8192 exist. (None of the numbered
  items holds the EPS context — it lives in the `alpha` tree.)

Over DIAG the same paths are refused (`opendir /nvm` → `DIAG_BAD_CMD`), which is why this AT command is the
practical way in.

## Notable vendor commands (from `AT+CLAC`)

| Command | What it does | Why it's interesting |
|---|---|---|
| `AT+QADBKEY?` | returns the module ID (ADB unlock challenge) | gateway to a [root shell](Root_Shell_via_ADB.md) |
| `AT+QCFG="usbcfg"` | shows/sets the USB composition incl. the **adb** flag | enables the ADB interface |
| `AT+QFASTBOOT` | reboot into fastboot | firmware flashing |
| `AT+QFDISK`, `AT+QMKFS`, `AT+QNAND` | partition / make filesystem / raw NAND ops | low-level flash — dangerous |
| `AT+QDIAGPORT` | configure the DIAG port | can move/disable DIAG |
| `AT+QLINUXCPU` | report the Linux-side CPU load | confirms the Linux AP |
| `AT+QPRINT`, `AT+QPRTPARA` | print / backup-restore parameters | — |
| `AT+QFCT`, `AT+QSDMOUNT` | factory test, SD mount | — |
| `AT+QFIREWALL` | built-in firewall rules | — |
| `AT+QWIFI*`, `AT+QWSERVER`, `AT+QWSSID…` | Wi-Fi AP control | only on Wi-Fi SKUs |
| `AT+QGPSCFG` | GNSS configuration | NMEA port |
| `AT+QSUBSYSVER`, `AT+QABOUT`, `AT+QVERSION` | detailed build info | — |

`AT+QLINUXCMD` does **not** exist on this firmware (`ERROR`) — the Linux side is reached through
[ADB](Root_Shell_via_ADB.md) instead.

## The `usbcfg` fields

`AT+QCFG=?` documents the composition string:

```
+QCFG: "usbcfg",<vid>,<pid>,<diag>,<nmea>,<at_port>,<modem>,<rmnet>,<adb>,<uac>
```

so the 8th value is the **adb** toggle. Default on this unit:

```
AT+QCFG="usbcfg"
+QCFG: "usbcfg",0x2C7C,0x0125,1,1,1,1,1,0,0
```

Setting that field to `1` adds the ADB interface (see [Root shell via ADB](Root_Shell_via_ADB.md)); it persists
across reboots.

## Quick enumeration script

[`tools/modem/qnvfr_ctx.py`](tools/modem/qnvfr_ctx.py) reads the EPS context / loci items over `AT+QNVFR`. A
one-off read of any path is just:

```powershell
# from a serial terminal at 115200 on the AT port:
AT+QNVFR="/nvm/alpha/modem/nas/lte_nas_eps_loci"
```
