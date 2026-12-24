# Root shell on the Quectel EC25-E through ADB

The EC25's Qualcomm MDM9607 runs a full Linux on its application processor. This is how to open a **root shell**
on it over ADB. Every step is listed in order, including the dead ends, so you can repeat it — and undo it.
It was the stepping stone to reading the [stored LTE keys](Extracting_the_Stored_K_ASME.md).

> ⚠ This is your own device, but the shell exposes live keys and SIM identifiers, and some commands can brick or
> wipe it. The only persistent change here is one USB-config flag, and [Reverting](#reverting) undoes everything.

| | |
|---|---|
| Module | Quectel EC25-E, `ATI` revision `EC25EFAR06A09M4G` |
| Chipset | Qualcomm MDM9607: an ARM Cortex-A7 running Linux, next to the Hexagon modem DSP |
| Linux | `Linux mdm9607-perf 3.18.20 #1 PREEMPT Tue Jul 21 01:56:41 UTC 2020 armv7l`, OpenEmbedded rootfs |
| Host | Windows 11, Quectel NDIS driver, Android SDK `adb.exe` (`%LOCALAPPDATA%\Android\Sdk\platform-tools\`) |
| Ports | AT = COM4, NMEA = COM7, DM = COM8. They depend on the USB socket: check them in Device Manager |

Summary: the ADB unlock code is a published md5crypt of the module ID. adbd runs as root, and only its *shell*
service asks for a login; its *file sync* service doesn't. So `adb pull` and `adb push` read and write files as
root. Replacing the 28-byte script that `adb shell` runs (`/system/bin/sh`) removes the login step.

Scripts used are in [`tools/modem/`](tools/modem). To undo everything, see [Reverting](#reverting).

---

## 1. Look for hidden AT commands

`AT+CLAC` lists every command the firmware registers: 230 of them, 142 starting with `+Q` or `$QC`. Besides the
documented ones there are commands for the Linux side and the flash:

```
+QADBKEY  +QLINUXCPU  +QFASTBOOT  +QNAND  +QMKFS  +QFDISK  +QDIAGPORT  +QPRINT  +QFCT  +QSDMOUNT
+QWIFI*   +QFIREWALL  +QSOFTSIMCFG  +QSIMBININST  +QSUBSYSVER  +QCFG (with "usbcfg", "ApRstLevel", ...)
```

`AT+QNVFR` (read a modem EFS file as hex) is also there. It was found earlier and is what finally reads the
K_ASME (see [Extracting the stored K_ASME](Extracting_the_Stored_K_ASME.md)). `AT+QLINUXCMD` does not exist
on this firmware (`ERROR`). More on these in [Hidden AT commands](Hidden_AT_Commands.md).

## 2. Read the ADB challenge and the USB layout

```
AT+QADBKEY?
+QADBKEY: 12345678                         <- your module ID (example), the salt for the unlock code
OK

AT+QCFG="usbcfg"
+QCFG: "usbcfg",0x2C7C,0x0125,1,1,1,1,1,0,0
OK
```

`AT+QCFG=?` names the `usbcfg` fields: `<vid>,<pid>,<diag>,<nmea>,<at_port>,<modem>,<rmnet>,<adb>,<uac>`.
So ADB is the 8th field, and it is 0 (off).

## 3. Compute the unlock code (md5crypt)

Quectel issues these codes per module. They are md5crypt (`$1$`) of the fixed string `SH_adb_quectel`, salted
with the module ID, and the code is the 16 characters after the `$1$<salt>$` prefix (string indexes 12 to 27):

```
$ openssl passwd -1 -salt 12345678 SH_adb_quectel
$1$12345678$0jXKXQwSwMxYoegx0S.I.1
            ^^^^^^^^^^^^^^^^
            0jXKXQwSwMxYoegx          <- unlock code
```

> `12345678` here is a **made-up example ID** (you can run the line above yourself and get the same result).
> Your module prints its own ID from `AT+QADBKEY?` — use that one.

`tools/modem/qadb.py <ID>` does the same in pure Python. It checks itself against OpenSSL
(`password`/`saltsalt` → `$1$saltsalt$qjXMvbEw8oaL.CzflDtaK/`).

## 4. Unlock and enable the ADB interface

```
AT+QADBKEY="0jXKXQwSwMxYoegx"
OK

AT+QCFG="usbcfg",0x2C7C,0x0125,1,1,1,1,1,1,0          <- adb = 1
OK
```

The module re-enumerates USB at once: the open COM4 handle failed with `GetOverlappedResult failed
(A device attached to the system is not functioning)`, which is expected. A few seconds later Device Manager
showed a new **ADB Interface** next to the Quectel ports. This setting persists across reboots.

```
> adb devices -l
(no serial number)     device transport_id:1
```

No RSA authorization prompt appeared: the device was usable at once.

## 5. `adb shell` → a login prompt

```
> adb shell id
 quectel-v : v1.0
 quectel-ID : 12345678
mdm9607-perf login:
```

Instead of running `id`, adbd starts a Quectel login. The command hangs at the prompt.

## 6. The sync service needs no login: reading files as root

adbd also serves the **file sync** protocol (`adb ls`, `adb pull`, `adb push`), and that one has no login.

```
> adb ls /
...  bin dev etc lib mnt run tmp sys var usr www boot data home proc sbin linuxrc WEBSERVER oemapp cache
     media share sdcard target build.prop system firmware

> adb ls /etc
00008100 00000251 5f164e8f shadow          <- mode 0100400: readable by root only
```

`adb pull /etc/shadow` works, so adbd (and its sync service) runs as **root**. These files were pulled for
analysis: `/etc/passwd`, `/etc/shadow`, `/etc/inittab`, `/etc/securetty`, `/build.prop`, `/bin/login`,
`/bin/login.shadow`, `/sbin/adbd`, `/system/bin/sh`.

From them:
- `/build.prop`: `ro.build.version.release=202007210149`; `/target`: `mdm9607-perf`.
- `/etc/inittab`: getty on the serial console `ttyHSL0` at 115200 baud; `tftp_server` and `fs-scrub-daemon`
  are respawned.
- `/etc/shadow`: only root has a password: `root:$1$EAIaRTnR$Tj08fKYyUKimBBPqug2w9.`

## 7. The root hash (a side note; not the way in)

A short dictionary run with OpenSSL matched the hash quickly:

```bash
target='$1$EAIaRTnR$Tj08fKYyUKimBBPqug2w9.'
for p in quectel Quectel quectel123 ... ; do
  [ "$(openssl passwd -1 -salt EAIaRTnR "$p")" = "$target" ] && echo "MATCH: $p"
done
# MATCH: 'quectel123'
```

But logging in through `adb shell` as `root` / `quectel123` still fails with `Login incorrect`. What was
checked:

| Idea | Result |
|---|---|
| Line endings | CR alone only echoes; LF and CRLF both reach `Password:`, which then rejects the password |
| `/etc/securetty` blocks root on a pty | No: it lists `pts/0`–`pts/3`, `ttyHSL0`, `ttyGS0`, … |
| What `/bin/login` really is | a symlink to `/bin/login.shadow`: shadow-utils 4.2.1 (`/Qualcomm/MDM9x07/MCU_R06/apps_proc/oe-core/.../shadow-4.2.1/src/login.c`) with Quectel changes |

`strings /bin/login.shadow` shows the banner format, the `crypt`/`getspnam_r` imports, and the constant
`SH_console_quectel` — the console counterpart of `SH_adb_quectel` — so the console login is most likely also
keyed off the module ID. The obvious md5crypt variants of it were rejected, and `LOGIN_RETRIES` is 3, so the
session drops after three tries. This scheme was not reverse-engineered further: step 9 makes it unnecessary.

## 8. Find what `adb shell` runs

`strings /sbin/adbd` shows the shell path `/system/bin/sh` (an Android default), plus `ro.secure`,
`ro.debuggable`, `service.adb.root`, `/data/misc/adb/adb_keys`. On this rootfs that path is a tiny script:

```
> adb ls /system/bin
000081ed 0000001c 5f164c36 sh           <- 28 bytes

> adb pull /system/bin/sh
#!/bin/sh
/bin/login.shadow
```

So the only thing between `adb shell` and a root `/bin/sh` is this two-line script; adbd itself is already root.

## 9. Replace `/system/bin/sh`

First a backup: the original is in [`modem_backup/system_bin_sh.orig`](modem_backup/system_bin_sh.orig).
The replacement passes adbd's `-c <command>` arguments on, so `adb shell <command>` still works:

```sh
#!/bin/sh
exec /bin/sh "$@"
```

**Attempt 1: plain `adb push`.** The file landed with mode `0666` (`000081b6`), so it could not be executed:

```
> adb shell id
- exec '/system/bin/sh' failed: Permission denied (13) -
```

**Attempt 2: push with an explicit mode.** The ADB sync `SEND` request carries the file mode itself
(`"<path>,<mode>"`). [`tools/modem/syncpush.py`](tools/modem/syncpush.py) talks to the local adb server
directly and sends `/system/bin/sh,0100755`:

```
> python tools\modem\syncpush.py sh_new /system/bin/sh
b'OKAY\x00\x00\x00\x00'
> adb shell id
uid=0(root) gid=0(root)
> adb shell "chmod 755 /system/bin/sh"          (tidy the mode)
```

`adb shell` is now an interactive root shell, and `adb shell "<cmd>"` runs single commands.

## 10. Gotcha: run `sync` after writing to the rootfs

The dongle was unplugged soon after step 9. After plugging it back in:

```
> adb shell id
- exec '/system/bin/sh' failed: Exec format error (8) -
> adb ls /system/bin
000081ff 00000000 6b1bc91c sh                   <- 0 bytes
```

The rootfs is UBIFS with write-back caching, and the new contents had never reached flash. The file sync
service still worked, so the fix was to push again and flush:

```
> python tools\modem\syncpush.py sh_new /system/bin/sh
> adb shell "chmod 755 /system/bin/sh; sync"
```

It has survived replugs since. **Always run `sync` after changing files on the modem.**

## 11. What the shell sees

```
/proc/mtd:  mtd2 "efs2" (22 MB, modem NV), mtd15 "modem", mtd18 "qdsp6sw_b", mtd20 "system", ...
mounts:     ubi0:rootfs on / (rw)   ubi0:usrfs on /data (rw)   ubi1:modem on /firmware (ro)
processes:  remote_efs_service, quectel-remotefs-service (/dev/smd8), tftp_server, atfwd_daemon,
            quectel_daemon, ql_manager_server, mbimd, QCMAP, ...
devices:    /dev/diag (local DIAG), /dev/subsys_modem, /dev/ramdump_modem, /dev/smem_log, /dev/mem
subsystems: subsys0 AR6320 (Wi-Fi) restart_level SYSTEM, subsys1 modem restart_level RELATED
```

Don't read **`/dev/mtd2` (efs2)** from Linux. It belongs to the modem DSP: `dd if=/dev/mtd2` spun at 100% CPU
in the kernel, wrote 0 bytes, ignored `kill -9`, and only a power cycle cleared it.
[Extracting the stored K_ASME](Extracting_the_Stored_K_ASME.md) reaches the modem's stored keys another way.

## Reverting

```
> python tools\modem\syncpush.py modem_backup\system_bin_sh.orig /system/bin/sh
> adb shell "chmod 755 /system/bin/sh; sync"        # same session, before anything else
AT+QCFG="usbcfg",0x2C7C,0x0125,1,1,1,1,1,0,0         # ADB off again (re-enumerates USB)
```

Run the first two lines in that order: once the original script is back, `adb shell` asks for a login again.

## Notes

- The ADB unlock code depends only on the module ID the modem prints and a fixed string, so it is reproducible
  offline with [`qadb.py`](tools/modem/qadb.py) / OpenSSL. Treat the resulting shell, and any keys or SIM
  identifiers it exposes, as sensitive, and never commit captures, dumps or key material.
- Everything here is reversible with the steps above; the only persistent change is the `usbcfg` adb flag.
