# Derive LTE keys & decrypt NAS/RRC (`lte_keys.lua`)

[`tools/wireshark/lte_keys.lua`](tools/wireshark/lte_keys.lua) is a Wireshark **postdissector**, pure Lua with
no external crypto libraries, that turns the authentication material in a capture into the full LTE key
hierarchy, verifies every NAS and RRC integrity MAC, and deciphers NAS messages — live, in the packet detail
tree.

Give it a capture that contains **either** a SIM authentication (CK/IK — see
[SIM sniffing](SIM_Sniffing_from_DIAG.md)) **or** the stored K_ASME injected from NV (see
[Extracting the K_ASME](Extracting_the_Stored_K_ASME.md)), and it does the rest.

## What it computes (TS 33.401, KDF = HMAC-SHA-256)

1. **AKA vectors from the SIM.** From `gsm_sim` traffic it pairs RAND/AUTN (from `AUTHENTICATE`) with CK/IK/RES
   (from the following `GET RESPONSE`).
2. **No MM/GMM/EPS mix-ups.** A vector feeds the LTE keys only if its RAND matches an **EMM** Authentication
   request (nas-eps msg 0x52). Vectors answering an MM/GMM request are labelled "UMTS … not used for EPS keys".
3. **Key derivation:**
   - `K_ASME = KDF(CK‖IK, 0x10, SN-id, SQN⊕AK)` — SN-id is the PLMN of the last TAI before the challenge
     (overridable in preferences).
   - `K_NASint`, `K_NASenc` — with the algorithm from the NAS Security Mode Command.
   - `K_eNB = KDF(K_ASME, 0x11, UL-NAS-COUNT)` — the right UL NAS COUNT is found by matching the RRC
     SecurityModeCommand's MAC-I.
   - `K_RRCint`, `K_RRCenc`, `K_UPenc` — from K_eNB.
4. **Integrity checks.**
   - **NAS:** every protected NAS message (header types 1–4) against every known context, both directions,
     COUNT = overflow×256 + SQN. Short-MAC SERVICE REQUEST (type 12) too.
   - **RRC:** every SRB PDCP PDU's MAC-I against the AS keys (COUNT = HFN×32 + SN, BEARER = SRB-id − 1).
5. **Deciphering.** EEA2-ciphered NAS messages are deciphered and the plaintext re-dissected under the verdict.

**Algorithms:** EIA2/EEA2 (AES-CMAC / AES-CTR) and EIA0/EEA0 — which covers this network (Pelephone 425-03 uses
EIA2/EEA2 for both NAS and RRC). EIA1/EEA1 (SNOW 3G) and EIA3/EEA3 (ZUC) are **not** implemented and are reported
as such. The crypto passes its published test vectors (FIPS-197, RFC 4231, RFC 4493, 33.401 EIA2/EEA2 set 1):

```powershell
$env:LTE_KEYS_SELFTEST=1; tshark -X lua_script:lte_keys.lua -r <any.pcapng> -c 1
```

## Install

```powershell
Copy-Item .\tools\wireshark\lte_keys.lua "$env:APPDATA\Wireshark\plugins\"
```

Restart Wireshark, or **Analyze → Reload Lua Plugins**.

## Use

Every packet it has something to say about gets an **"LTE security: keys and integrity"** tree.

| Display filter | Shows |
|---|---|
| `lte_keys.nas_mac_ok == 1` / `== 0` | NAS messages whose MAC verified / didn't |
| `lte_keys.rrc_mac_ok == 1` / `== 0` | SRB PDCP PDUs whose MAC-I verified / didn't |
| `lte_keys.kasme` | where each EPS context is shown (challenge, SIM answer, NAS SMC, NV read) |
| `lte_keys.kenb` | RRC SecurityModeCommands, with K_eNB / K_RRCint / K_RRCenc / K_UPenc |
| `lte_keys.aka.type == "UMTS"` | MM/GMM authentications (kept out of the LTE keys) |
| `lte_keys.nas_plain` | deciphered NAS messages |
| `lte_keys.ctx == 2` | everything verified with EPS context #2 |

**Tools → LTE keys → Show derived keys** lists every context and its keys in a copyable window.

With `tshark`, use **`-2`** (two-pass): a verdict can depend on a later packet (e.g. a SIM answer logged after the
NAS SMC, or an NV-key packet injected after the messages it unlocks). The plugin re-checks waiting messages when
a new context appears; the second pass prints the final result. The GUI does this automatically.

## Three ways to get the key into the capture

Usually the UE does **not** authenticate when it connects — on a Service Request, a `CFUN=0/1` re-attach, or a
TAU it re-uses its **stored** EPS security context (only K_eNB is new, from that connection's UL NAS COUNT; the
NAS COUNTs carry on across power cycles). So a capture often has no CK/IK in it at all. The EC25 keeps the
context (K_ASME, eKSI, NAS COUNTs) in its own NV, not on the SIM. Three ways to still get keys:

1. **NV keys (best, default with the extcap).** The extcap reads the stored context from modem NV with
   `AT+QNVFR` and injects it as a GSMTAP log packet; the plugin uses it directly. A capture with **no AKA and no
   key store** then verifies and deciphers. See [Extracting the K_ASME](Extracting_the_Stored_K_ASME.md).
   *In our testing a no-AKA capture (detach, re-attach with the stored context, RRC SMC, traffic) had all 13 NAS
   MACs and 16 PDCP MAC-Is verify from the single injected NV packet, with the key store off.*
2. **Force an AKA** at capture start, so the capture carries its own CK/IK — see
   [Forcing AKA](Forcing_Authentication_AKA.md).
3. **The key store** (for captures that already exist).

## The key store

- Every K_ASME that verified ≥1 MAC is saved — with eKSI, algorithms and highest NAS COUNTs — to
  `lte_keys_contexts.txt` in `%APPDATA%\Wireshark\`.
- Messages no capture-local context verifies are retried against stored contexts (COUNT search starts from the
  stored counts). A match shows "K_ASME from the key store …, no AKA in this capture", then behaves like any
  context (short-MAC Service Requests, K_eNB per RRC SMC, PDCP MAC-I, NAS deciphering).
- Build the store by opening old captures once (or `tshark -2 -r <file>`), oldest first. Add keys by hand in the
  preferences ("Extra K_ASME values"), or disable with "Remember K_ASME between captures".

> ⚠ `lte_keys_contexts.txt` holds **secret keys**. Don't share it, and don't commit it.

## Independent cross-check

The modem's own PDCP DIAG records (0xB0B5 / 0xB0A3) contain the AS keys it actually used. In testing, all the
K_RRCint / K_RRCenc / K_UPenc values the plugin derived appeared **byte-for-byte** in the raw DIAG stream —
while K_ASME, K_eNB and the NAS keys never appear in DIAG (so deriving them is the whole point). The key chain
was also reproduced independently in Python (hmac/hashlib + pycryptodome).

## Companion: `scat.lua`

[`tools/wireshark/scat.lua`](tools/wireshark/scat.lua) is SCAT's own GSMTAPv3 dissector (upstream commit
`d8c3d658`, SHA-256 `356FE2BB…A6A60`). It decodes GSMTAPv3 frames (not yet in mainline Wireshark), handles
SCAT's LTE MAC on port 4729, and binds UDP 47290 to IP. Install per-user:

```powershell
Copy-Item .\tools\wireshark\scat.lua "$env:APPDATA\Wireshark\plugins\"
```

**Port 47290 caveat:** this modem sends 3G RLC frames to 47290 in `umts-rlc` framing, not IP. Because scat.lua
binds that port to IP, they show as "Bogus IP version (7)" unless heuristics run first. `start-capture.ps1
-Wireshark` passes the right flags; for saved files open them with:

```powershell
& 'C:\Program Files\Wireshark\Wireshark.exe' -o udp.try_heuristic_first:TRUE `
  --enable-heuristic rlc_udp --enable-heuristic mac_lte_udp `
  --enable-heuristic rlc_lte_udp --enable-heuristic pdcp_lte_udp <file.pcapng>
```

(The [extcap](Live_Capture_with_Wireshark.md) avoids this by moving those frames to 47291.)
