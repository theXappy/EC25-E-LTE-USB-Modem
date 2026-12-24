# Reading the stored K_ASME from the EC25-E

**Goal:** get the LTE K_ASME (the root of the EPS key hierarchy) out of the EC25, so that a capture containing
**no authentication at all** can still be verified and deciphered by
[`lte_keys.lua`](LTE_Key_Derivation_and_Decryption.md).

The key lives in the modem's own non-volatile memory, not on the SIM, and DIAG refuses to expose it. The payoff
is a single AT command:

```
AT+QNVFR="/nvm/alpha/modem/nas/lte_nas_emm_eps_native_context"
```

The hard part was finding that path. This page shows how it was found — by dumping the modem DSP's RAM over a
[root shell](Root_Shell_via_ADB.md) — and then how to just use the command. If you only want keys, skip to
[Step 4](#step-4-read-it-live-with-one-at-command); the RAM-dump steps are the "how we know" and need the root
shell and `adb` file access first. Scripts are in [`tools/modem/`](tools/modem).

---

## Background: why the key is hard to get

- The EC25 keeps its native EPS security context (K_ASME, eKSI, NAS COUNTs) in modem NV. At power-off it writes
  only the 3G CK/IK (EF_Keys) to the USIM; it never writes EF_EPSNSC. So a capture without an AKA has no
  K_ASME in it anywhere.
- DIAG does not help (all checked earlier in this project):
  - EFS `opendir` on `/nvm` or `/safe` returns `DIAG_BAD_CMD`; every other path is readable.
  - With the whole LTE/NR log mask on, K_ASME and the NAS keys never appear. Only the derived AS keys
    (K_RRCint/K_RRCenc/K_UPenc) show up, in the PDCP records 0xB0B5/0xB0A3.
  - `DIAG_SPC_F` (0x25), `DIAG_PASSWORD_F` (0x41) and legacy NV read (0x26) all return `DIAG_BAD_CMD`.
- `AT+QNVFR` reads modem EFS files as hex and *does* bypass the DIAG `/nvm` block, but an earlier sweep of the
  numbered items `/nvm/num/0..8192` found no K_ASME. The named path had to be found some other way.

## Step 1: capture the modem DSP's RAM (SSR ramdump)

The MDM9607 restarts a crashed subsystem and can hand its RAM to Linux first ("subsystem restart" / ramdump).
From the root shell:

```sh
echo 1 > /sys/module/subsystem_restart/parameters/enable_ramdumps
# start a reader in the background; the device appears once the modem crashes
( cat /dev/ramdump_modem | lzop -1 > /data/rd_modem.lzo; echo done $? > /data/rd_done ) &
```

Then crash the modem DSP with the DIAG "error fatal" command on the DM port (COM8). The packet is
`4B 25 03 00` wrapped in HDLC; [`tools/modem/diag_crash.py`](tools/modem/diag_crash.py) sends it:

```
> python tools\modem\diag_crash.py COM8
sending 4b250300
reply: 4b250300923a7e
```

The kernel log shows the sequence, and `subsys1 modem` has `restart_level RELATED`, so the modem reboots by
itself in about 12 seconds:

```
Quectel_ModemFatalErrProcess,modem Fatal times=0.
subsys-restart: Shutting down modem
pil-q6v5-mss: modem: loading from 0x82700000 to 0x87a00000
subsys-restart: Restart sequence for modem completed.
state ONLINE
```

`/dev/ramdump_modem` streamed the modem region (`0x82700000`–`0x87a00000`, about 83 MB). It was written
compressed to `/data`, then pulled in chunks (this adbd has no `exec-out`, and `/tmp` is tiny):

```sh
# on the host: decompress on the device in 32 MiB slices, pull each
lzop -dc /data/rd_modem.lzo | tail -c +<offset> | head -c 33554432 > /var/volatile/part
adb pull /var/volatile/part part
```

Result: `rd_modem.bin`, 86,717,108 bytes. **This is raw modem RAM with live keys in it — keep it off the
repo and delete it when done.**

## Step 2: find the K_ASME in the dump

`lte_keys.lua` keeps a key store (`%APPDATA%\Wireshark\lte_keys_contexts.txt`) with K_ASME values recovered
earlier from captures that did contain an AKA. [`tools/modem/find_kasme.py`](tools/modem/find_kasme.py)
searches the dump for each of them (printing offsets only, never key bytes):

```
> python tools\modem\find_kasme.py rd_modem.bin "%APPDATA%\Wireshark\lte_keys_contexts.txt"
store contexts: 8  dump bytes: 86717108
ctx #6 (saved 2026-12-05T11:17:49Z) as-is: 1 hit(s) at 0x846b97a9
done
```

A stored K_ASME was present verbatim in the modem's RAM.

## Step 3: read the surrounding structure → the EFS path

[`tools/modem/ctx_layout.py`](tools/modem/ctx_layout.py) dumps the bytes around that hit (masking all
derived key material) and confirmed the layout by also finding the NAS keys derived from this K_ASME nearby. The
revealing part is the ASCII **just before** the key — the modem's EFS cache stores each item next to its name:

```
-64   .. 6c 74 65 5f 6e 61 73 5f 54 49 4e 5f 69 74 65 6d   lte_nas_TIN_item
-32   .. 6c 74 65 5f 6e 61 73 5f 65 6d 6d 5f 65 70 73 5f   lte_nas_emm_eps_
-16   6e 61 74 69 76 65 5f 63 6f 6e 74 65 78 74 6e ff 01   native_context..
  0   KK KK KK KK KK KK KK KK KK KK KK KK KK KK KK KK      <- K_ASME (32 bytes)
 +16  KK KK KK KK KK KK KK KK KK KK KK KK KK KK KK KK
 +32  1a 00 00 00 0c 00 00 00 00 07 02 02 ..               <- UL=26, DL=12, 00, flags=07, EIA2, EEA2
```

And elsewhere in the dump the EFS layer stores the full path string:

```
/nvm/alpha/modem/nas/lte_nas_emm_eps_native_context
/nvm/alpha/modem/nas/lte_nas_eps_loci
```

So the stored context is the item `lte_nas_emm_eps_native_context` under `/nvm/alpha/modem/nas/` — the
`/nvm/alpha/` (named-items) tree, which is why the earlier `/nvm/num/` (numbered-items) sweep missed it.

## Step 4: read it live with one AT command

No crash and no ADB needed from here on — `AT+QNVFR` on the AT port (COM4) returns the item as hex:

```
AT+QNVFR="/nvm/alpha/modem/nas/lte_nas_emm_eps_native_context"
+QNVFR: <64 hex chars = the 32-byte K_ASME>1A0000000C00000000070202
#      └─ K_ASME (redacted) ─┘└ ul=0x1A ┘└ dl=0x0C ┘└eksi┘└flags┘└EIA2┘└EEA2┘
OK
```

### Record layout (44 bytes)

| Offset | Len | Field |
|---|---|---|
| 0  | 32 | **K_ASME** |
| 32 | 4  | UL NAS COUNT (uint32, little-endian) |
| 36 | 4  | DL NAS COUNT (uint32, little-endian) |
| 40 | 1  | eKSI |
| 41 | 1  | flags (`0x07` observed) |
| 42 | 1  | NAS integrity algorithm (2 = EIA2) |
| 43 | 1  | NAS ciphering algorithm (2 = EEA2) |

The neighbouring item `/nvm/alpha/modem/nas/lte_nas_eps_loci` (18 bytes) holds the GUTI, the last TAI and the
EPS update status.

### NV lags the live context

The modem keeps its working context in DSP RAM and writes it back to NV only at certain points (a detach is
one). So the NV copy can lag the live context. Two things to know:

- **Right after a new SIM / fresh attach, NV may hold no valid context yet.** Observed on a freshly inserted SIM
  (2026-12-24): the item read back with `ul=dl=0xFFFFFFFF` and `EIA0/EEA0` — an erased placeholder. A single
  `AT+CFUN=0` detach made the modem write the real context back (`eksi 0, ul 33, dl 20, EIA2/EEA2`). So if the
  counts come back as `0xFFFFFFFF`, trigger a detach (or just wait for one) and read again.
- **Right after an AKA, the NV copy can still be the previous context** until the next write-back. Earlier
  testing saw UL/DL go `26/12` → (detach) → `2/2` → (traffic) → `6/4`, each change reaching NV a little later.

The tooling handles both by re-reading NV periodically (below).

## Step 5: the tooling uses it automatically

[`tools/extcap/scat_extcap.py`](tools/extcap/scat_extcap.py) reads this item with `AT+QNVFR` at capture start, after Force AKA, on a new
**NV keys** toolbar button, and every 20 s (writing a new record only when it changes). Each read goes into the
capture as a GSMTAP log packet:

```
modem NV EPS context: kasme=<64 hex> eksi=0 ul=26 dl=12 int=2 enc=2 flags=0x07 source=AT+QNVFR
```

The toolbar log shows only a short SHA-256 fingerprint of the key, never the key itself — but **the capture now
contains the secret K_ASME**, so treat capture files accordingly.

[`tools/wireshark/lte_keys.lua`](tools/wireshark/lte_keys.lua) parses that packet, registers the context like a stored one, and derives
K_NASint/K_NASenc/K_eNB/RRC/UP keys from it. When the packet arrives after the messages that used the context
(because NV lagged), it re-checks the earlier unverified NAS messages — so run tshark with `-2`.

### Proof

Capture a session with **no AKA at all** — one NV packet at the start, then a detach, a re-attach with the
stored context, RRC security setup and traffic — and check it with the key store switched off:

```
> tshark -2 -r <your_no_aka_capture>.pcapng -o lte_keys.use_store:FALSE -Y "lte_keys.nas_mac_ok == 0 || lte_keys.rrc_mac_ok == 0"
(no output)
> ... -Y "lte_keys.nas_mac_ok == 1"   -> 13
> ... -Y "lte_keys.rrc_mac_ok == 1"   -> 16
```

In our run, all 13 NAS MACs and all 16 PDCP MAC-Is verified from the single injected NV packet alone — no AKA
and no key store. (No sample capture is shipped: a real one contains your live K_ASME and IMSI.)

## Files

| File | Purpose |
|---|---|
| [`tools/modem/diag_crash.py`](tools/modem/diag_crash.py) | send the DIAG err-fatal packet to crash the modem DSP |
| [`tools/modem/find_kasme.py`](tools/modem/find_kasme.py) | search a RAM dump for stored K_ASMEs (offsets only) |
| [`tools/modem/ctx_layout.py`](tools/modem/ctx_layout.py) | show the record layout around a K_ASME, key bytes masked |
| [`tools/modem/qnvfr_ctx.py`](tools/modem/qnvfr_ctx.py) | read the context / loci items over `AT+QNVFR` |
| [`tools/extcap/scat_extcap.py`](tools/extcap/scat_extcap.py) | embeds the NV context into captures |
| [`tools/wireshark/lte_keys.lua`](tools/wireshark/lte_keys.lua) | uses the embedded NV context |
