# What the DIAG logs truncate

The EC25's Qualcomm DIAG interface is the source for everything in this repo (RRC, NAS, SIM I/O, the
user plane). It is excellent for signalling, but its **layer-2 logs are deliberately cut short in the modem
firmware** — not by SCAT and not by the log mask. This page records exactly what is complete and what is not,
so you don't waste time chasing payloads that the modem never emits.

Probed on 2026-12-04 by enabling *every* WCDMA (equip 4) and LTE (equip 11) log code and forcing registrations
and traffic. Turning the whole mask on did not make the truncated records any longer.

## Complete (safe to rely on)

| Data | DIAG source | Notes |
|---|---|---|
| **RRC** (LTE / WCDMA / GSM) | OTA message logs | Full messages, both directions |
| **NAS** (EMM/ESM, MM/GMM/SM) | OTA message logs | Full messages; `lte_keys.lua` deciphers EEA2 NAS |
| **Signalling-bearer PDCP** (SRB) | PDCP integrity logs | Full PDU incl. MAC-I — this is what RRC integrity checking uses |
| **User-plane IP** | SCAT `ip` layer | Full IP packets |
| **SIM I/O** (0x1098 / 0x14CE) | UIM data log | Complete; see [SIM sniffing](SIM_Sniffing_from_DIAG.md) |
| **AS keys** | PDCP cipher logs (0xB0B5/0xB0A3) | K_RRCint/K_RRCenc/K_UPenc appear verbatim |

## Truncated (don't expect full payloads)

| Layer | Log codes | What you get |
|---|---|---|
| **WCDMA RLC AM signalling PDUs** | 0x4135 DL, 0x413C UL | only **5 bytes** of each 18-byte PDU; SCAT prints 0x413C to stdout only, so it never reaches Wireshark |
| **LTE MAC transport blocks** | 0xB063 / 0xB064 | **MAC header only** |
| **LTE RLC AM "All PDU"** | 0xB082 DL, 0xB092 UL | **header bytes only**; SCAT doesn't parse them. 0xB087/0xB097 are fixed-size stats |
| **LTE data-bearer PDCP** (DRB) | 0xB0A3 / 0xB0B3 | only **~4 bytes** of each DRB PDU; subpacket version 0x03, which SCAT 2.1.2 doesn't parse (this is the repeating `Unexpected PDCP Cipher Data Subpacket version 3` warning). These records also carry the session ciphering keys |

## What this means in practice

- You **can** fully reconstruct signalling (RRC + NAS), verify every NAS and SRB integrity MAC, and derive the
  whole LTE key hierarchy — see [LTE key derivation](LTE_Key_Derivation_and_Decryption.md).
- You **cannot** reassemble user-plane data from the RLC/MAC/DRB-PDCP logs — the bytes simply aren't there.
  Capture the user plane as **IP** instead (SCAT's `ip` layer, on by default), which is complete.
- If you genuinely need raw L2 bytes, the only route is the modem's own memory (see
  [Extracting the stored K_ASME](Extracting_the_Stored_K_ASME.md) for how the modem RAM / NV is reached) — but
  for almost all analysis the IP layer plus signalling is enough.

> Measured on firmware `EC25EFAR06A09M4G`. Other EC25 builds may differ, but the truncation is a long-standing
> Qualcomm/Quectel trait, so expect the same pattern.
