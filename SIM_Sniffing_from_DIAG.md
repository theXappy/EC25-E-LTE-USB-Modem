# Sniff the SIM card from DIAG (no logic analyzer)

To watch the exchange between the modem and the SIM — the `AUTHENTICATE` challenge, the card's RES/CK/IK, file
reads — people usually solder onto the SIM's I/O line with a logic analyzer. **You don't need to.** The EC25
logs every byte it exchanges with the SIM over DIAG, and the SCAT extcap in this repo decodes it into proper
`gsm_sim` packets in Wireshark.

## How it works

The modem emits a DIAG log (**0x1098 "UIM data"**, or **0x14CE** on dual-SIM modems) containing every character
on the SIM I/O line, tagged with direction. SCAT enables this log but has no parser for it, so the
[extcap](Live_Capture_with_Wireshark.md) decodes it itself:

1. It rebuilds the ISO 7816-3 **T=0** exchanges from the direction-tagged byte stream (procedure bytes stripped).
2. It emits each APDU as a **GSMTAP type SIM** packet (UDP 4729), which Wireshark hands to its `gsm_sim`
   dissector. The ATR is decoded too; the PPS exchange goes to the Log window.

This is on by default — just capture. (Disable with the "Skip SIM APDUs" option.)

## What you can see

| Display filter | Shows |
|---|---|
| `gsm_sim` or `gsmtap.type == 4` | all SIM APDUs (and ATR) |
| `gsm_sim.auth_rand` | the RAND sent to the card in `AUTHENTICATE` |
| `gsm_sim.auth_autn` | the AUTN (network authentication token) |
| `gsm_sim.auth_res` | the card's RES |
| `gsm_sim.auth_ck` / `gsm_sim.auth_ik` | **CK / IK** — the 3G keys the whole LTE hierarchy is built from |

Those CK/IK are exactly what [`lte_keys.lua`](LTE_Key_Derivation_and_Decryption.md) needs to derive K_ASME and
decrypt the session. Seeing them on the wire is what makes the decryption workflow self-contained.

Timestamps use the modem clock, same as RRC/NAS, so a SIM `AUTHENTICATE` lands 10–20 ms after the network's
Authentication Request — no clock-shifting needed to line them up.

## Is it trustworthy? (validated against hardware)

Checked against a real logic-analyzer SIM sniffer on 2026-12-05: two power-ups and six AKAs (MM, GMM, EPS — two
each) produced **780 APDUs + 2 ATRs, byte-identical to the hardware sniffer's, none missing**. Long transfers
are split across DIAG records (≤247 bytes each); the extcap rejoins them, and every reply length checked out.

What a hardware sniffer still adds, if you have one:

- electrical-level faults (parity errors, timing glitches) the modem's log abstracts away,
- traffic in the first ~20 s before the DIAG session is up (e.g. the very first power-up ATR),
- an account independent of the modem's own.

For APDU / AKA work, though, the DIAG-derived SIM trace is enough — no hardware required.

## Try it

1. Install and start the [SCAT extcap](Live_Capture_with_Wireshark.md).
2. Filter on `gsm_sim`.
3. Trigger SIM activity: re-insert the SIM logically with the **Re-attach** button, or force authentication with
   **Force AKA** (see [Forcing AKA](Forcing_Authentication_AKA.md)). You'll see the `AUTHENTICATE` command with
   RAND/AUTN and the card's response with RES/CK/IK.

> **Privacy:** this trace contains your IMSI and your live CK/IK/K_ASME. Keep these captures private.
