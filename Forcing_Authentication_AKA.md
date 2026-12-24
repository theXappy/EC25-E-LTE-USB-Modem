# Force the network to authenticate (AKA on demand)

To derive LTE keys from the SIM's CK/IK you need a capture that contains an **authentication** (AKA). But a
phone — or this modem — normally authenticates only rarely: on most connections it re-uses its stored security
context, so a capture can contain **no AKA at all**. This page is how to *make* the network run a fresh AKA on
demand, so your capture carries its own keys.

> If you'd rather not touch the radio, you can instead read the stored key straight out of the modem — see
> [Extracting the stored K_ASME](Extracting_the_Stored_K_ASME.md). Forcing an AKA is the "clean RF" route;
> reading NV is the "no RF churn" route. Both are supported by the tooling.

## The recipe (verified on Pelephone 425-03)

```
AT+CFUN=0                    detach (this does an IMSI detach)
AT+CFUN=1                    re-attach to LTE                              (wait ~20 s)
AT+QCFG="nwscanmode",2,1     lock to WCDMA → 3G IMSI attach → MM + GMM AKA (wait ~40 s)
AT+QCFG="nwscanmode",0,1     back to automatic → return to LTE → EPS AKA   (wait ~30 s)
```

About 95 s total, and it leaves `nwscanmode` back at automatic.

## Why it works (and why simpler things don't)

- The **IMSI detach** at `AT+CFUN=0` makes the next 3G registration a full **IMSI attach**, which this network
  authenticates (MM + GMM AKA). The fresh 3G keys then trigger a new **EPS AKA** when the modem returns to LTE.
- Verified 3/3 cycles on 2026-12-05.
- **What does *not* work here:**
  - `nwscanmode` switching alone — no AKA, even 4 minutes apart; the network just sends an Identity Request and
    reuses keys.
  - A plain `AT+CFUN=0/1` cycle alone — the UE re-attaches to LTE with its GUTI and the stored context, no AKA.

The IMSI-detach-then-3G-attach is the part that forces it. Other networks may authenticate more readily; this
recipe is the reliable one for 425-03.

## The easy way: let the extcap do it

The [SCAT extcap](Live_Capture_with_Wireshark.md) has this built in:

- **Force AKA** toolbar button — runs the recipe once, with progress in the Log window.
- **"Force AKA at capture start"** option — runs it ~10 s after the capture begins (once per capture, not after a
  reconnect).

After it, the capture holds a fresh EPS AKA and [`lte_keys.lua`](LTE_Key_Derivation_and_Decryption.md) derives
every key from the SIM's CK/IK with no key store needed. *In our testing, everything from the in-capture AKA
onward verified with the key store switched off — including later no-AKA Service Requests that re-use the
just-established context.*

## Doing it by hand

From any AT terminal (or the extcap's **AT** box), paste the four commands above with the waits between them.
Watch a parallel [capture](Live_Capture_with_Wireshark.md) filtered on `nas-eps.nas_msg_emm_type == 0x52`
(EMM Authentication request) and `gsm_sim.auth_rand` to see the challenge and the SIM's answer appear.

> Restore `AT+QCFG="nwscanmode",0,1` (automatic) afterwards if you interrupt the recipe partway, or the modem
> will stay locked to the mode you left it in.
