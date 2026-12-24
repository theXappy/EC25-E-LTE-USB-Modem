--[[
lte_keys.lua - LTE key derivation and integrity verification for Wireshark (postdissector)

What it does, per capture (first pass, in packet order):
  1. Collects USIM authentication results from SIM traffic (gsm_sim): RAND+AUTN from each AUTHENTICATE
     command, CK+IK(+RES) from the GET RESPONSE that follows it on the same interface.
  2. Collects network challenges: EPS (EMM Authentication request, nas-eps) and UMTS/GSM (MM/GMM
     Authentication request, gsm_a.dtap). A SIM vector becomes an EPS security context only if its RAND
     matches an *EPS* challenge. RANDs answered for MM/GMM are listed as such and never used for EPS keys.
  3. Derives (TS 33.401 Annex A):  K_ASME = KDF(CK||IK, 0x10, SN id, SQN^AK)
                                    K_NASint / K_NASenc = KDF(K_ASME, 0x15, 2|1, alg)
                                    K_eNB = KDF(K_ASME, 0x11, UL NAS COUNT)
                                    K_RRCint / K_RRCenc / K_UPenc = KDF(K_eNB, 0x15, 4|3|5, alg)
  4. Verifies the MAC of every security-protected NAS message (security header types 1-4) against every
     known EPS context, and the PDCP MAC-I of every SRB PDU against the AS keys. The UL NAS COUNT used for
     K_eNB is found by checking the RRC SecurityModeCommand's MAC-I.
  5. Deciphers NAS messages (EEA2) with the matching K_NASenc and shows them dissected.

Algorithms implemented in pure Lua: HMAC-SHA-256 (KDF), AES-128, EIA2 (AES-CMAC), EEA2 (AES-CTR), plus
EIA0/EEA0. EIA1/EEA1 (SNOW 3G) and EIA3/EEA3 (ZUC) are not implemented: messages using them are reported.

Packets whose verdict depends on later packets (e.g. the SIM's GET RESPONSE logged after the NAS SMC
because of a clock offset) are re-checked when a new context appears: use two-pass dissection
(Wireshark GUI does this; with tshark use -2).

Key store (since 1.1.0): every K_ASME that verified at least one MAC is remembered, with its algorithms and
the highest NAS COUNTs seen, in lte_keys_contexts.txt in the personal Wireshark configuration folder. Later
captures in which the UE re-uses that EPS context without a new AKA (Service Requests, re-attach or TAU with
the stored context, which the UE keeps in its own non-volatile memory) are verified with the stored keys.

Display filters:  lte_keys.nas_mac_ok == 1 / == 0,  lte_keys.rrc_mac_ok == 1 / == 0,  lte_keys.ctx == 2,
                  lte_keys.kasme,  lte_keys.aka.type == "EPS"
]]

local VERSION = "1.2.0"

-------------------------------------------------------------------------------------------------- crypto
local M32 = 0xffffffff
local spack, sunpack, sbyte, schar, srep = string.pack, string.unpack, string.byte, string.char, string.rep

local function hex(s) return (s:gsub(".", function(c) return string.format("%02x", sbyte(c)) end)) end
local function unhex(h) return (h:gsub("%X", ""):gsub("%x%x", function(x) return schar(tonumber(x, 16)) end)) end

-- SHA-256
local K256 = {
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 }

local function rotr(x, n) return ((x >> n) | (x << (32 - n))) & M32 end

local function sha256(msg)
  local ml = #msg
  msg = msg .. "\128" .. srep("\0", (55 - ml) % 64) .. spack(">I8", ml * 8)
  local h0, h1, h2, h3 = 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
  local h4, h5, h6, h7 = 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  local w = {}
  for chunk = 1, #msg, 64 do
    for i = 0, 15 do w[i] = sunpack(">I4", msg, chunk + i * 4) end
    for i = 16, 63 do
      local v15, v2 = w[i - 15], w[i - 2]
      local s0 = rotr(v15, 7) ~ rotr(v15, 18) ~ (v15 >> 3)
      local s1 = rotr(v2, 17) ~ rotr(v2, 19) ~ (v2 >> 10)
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & M32
    end
    local a, b, c, d, e, f, g, h = h0, h1, h2, h3, h4, h5, h6, h7
    for i = 0, 63 do
      local S1 = rotr(e, 6) ~ rotr(e, 11) ~ rotr(e, 25)
      local ch = (e & f) ~ ((~e) & g)
      local t1 = (h + S1 + ch + K256[i + 1] + w[i]) & M32
      local S0 = rotr(a, 2) ~ rotr(a, 13) ~ rotr(a, 22)
      local maj = (a & b) ~ (a & c) ~ (b & c)
      h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M32, c, b, a, (t1 + S0 + maj) & M32
    end
    h0, h1, h2, h3 = (h0 + a) & M32, (h1 + b) & M32, (h2 + c) & M32, (h3 + d) & M32
    h4, h5, h6, h7 = (h4 + e) & M32, (h5 + f) & M32, (h6 + g) & M32, (h7 + h) & M32
  end
  return spack(">I4I4I4I4I4I4I4I4", h0, h1, h2, h3, h4, h5, h6, h7)
end

local function xor_str(a, b)  -- equal lengths
  local out = {}
  for i = 1, #a do out[i] = schar(sbyte(a, i) ~ sbyte(b, i)) end
  return table.concat(out)
end

local function hmac_sha256(key, msg)
  if #key > 64 then key = sha256(key) end
  key = key .. srep("\0", 64 - #key)
  return sha256(xor_str(key, srep("\92", 64)) .. sha256(xor_str(key, srep("\54", 64)) .. msg))
end

-- 33.220 Annex B KDF: HMAC-SHA-256(Key, FC || P0 || L0 || P1 || L1 ...)
local function kdf(key, fc, ...)
  local s = { schar(fc) }
  for _, p in ipairs({ ... }) do s[#s + 1] = p .. spack(">I2", #p) end
  return hmac_sha256(key, table.concat(s))
end

-- AES-128 (encryption only)
local SBOX = {}
do
  local p, q = 1, 1
  local function rotl8(x, s) return ((x << s) | (x >> (8 - s))) & 0xff end
  repeat
    p = p ~ ((p << 1) & 0xff) ~ (((p & 0x80) ~= 0) and 0x1b or 0)
    q = q ~ (q << 1); q = q ~ (q << 2); q = q ~ (q << 4); q = q & 0xff
    if (q & 0x80) ~= 0 then q = q ~ 0x09 end
    SBOX[p] = q ~ rotl8(q, 1) ~ rotl8(q, 2) ~ rotl8(q, 3) ~ rotl8(q, 4) ~ 0x63
  until p == 1
  SBOX[0] = 0x63
end
local XT = {}
for i = 0, 255 do XT[i] = ((i << 1) ~ (((i & 0x80) ~= 0) and 0x1b or 0)) & 0xff end

local function aes_expand(key)
  local w = { sbyte(key, 1, 16) }  -- 1-based bytes
  local rcon = 1
  for i = 17, 176, 4 do
    local t0, t1, t2, t3 = w[i - 4], w[i - 3], w[i - 2], w[i - 1]
    if (i - 1) % 16 == 0 then
      t0, t1, t2, t3 = SBOX[t1] ~ rcon, SBOX[t2], SBOX[t3], SBOX[t0]
      rcon = XT[rcon]
    end
    w[i], w[i + 1], w[i + 2], w[i + 3] = w[i - 16] ~ t0, w[i - 15] ~ t1, w[i - 14] ~ t2, w[i - 13] ~ t3
  end
  return w
end

local function aes_encrypt(rk, block)
  local s = { sbyte(block, 1, 16) }
  for i = 1, 16 do s[i] = s[i] ~ rk[i] end
  for round = 1, 10 do
    -- SubBytes + ShiftRows (column-major state: s[r + 4c + 1])
    local t = {}
    for c = 0, 3 do
      for r = 0, 3 do t[r + 4 * c + 1] = SBOX[s[r + 4 * ((c + r) % 4) + 1]] end
    end
    if round < 10 then  -- MixColumns
      for c = 0, 3 do
        local i = 4 * c
        local a0, a1, a2, a3 = t[i + 1], t[i + 2], t[i + 3], t[i + 4]
        local x = a0 ~ a1 ~ a2 ~ a3
        t[i + 1] = a0 ~ x ~ XT[a0 ~ a1]
        t[i + 2] = a1 ~ x ~ XT[a1 ~ a2]
        t[i + 3] = a2 ~ x ~ XT[a2 ~ a3]
        t[i + 4] = a3 ~ x ~ XT[a3 ~ a0]
      end
    end
    local o = round * 16
    for i = 1, 16 do s[i] = t[i] ~ rk[o + i] end
  end
  return schar(table.unpack(s))
end

local rk_cache = setmetatable({}, { __mode = "k" })
local function round_keys(key)
  local rk = rk_cache[key]
  if not rk then rk = aes_expand(key); rk_cache[key] = rk end
  return rk
end

local function dbl(b)  -- GF(2^128) doubling for CMAC subkeys
  local hi, lo = sunpack(">i8i8", b)
  local msb = (hi >> 63) & 1
  hi = (hi << 1) | ((lo >> 63) & 1)
  lo = lo << 1
  if msb == 1 then lo = lo ~ 0x87 end
  return spack(">i8i8", hi, lo)
end

local function xor16(a, b)
  local a1, a2 = sunpack(">i8i8", a)
  local b1, b2 = sunpack(">i8i8", b)
  return spack(">i8i8", a1 ~ b1, a2 ~ b2)
end

local function aes_cmac(key, msg)
  local rk = round_keys(key)
  local k1 = dbl(aes_encrypt(rk, srep("\0", 16)))
  local k2 = dbl(k1)
  local n = math.max(1, (#msg + 15) // 16)
  local last = msg:sub((n - 1) * 16 + 1)
  if #last == 16 then last = xor16(last, k1)
  else last = xor16(last .. "\128" .. srep("\0", 15 - #last), k2) end
  local x = srep("\0", 16)
  for i = 1, n - 1 do x = aes_encrypt(rk, xor16(x, msg:sub((i - 1) * 16 + 1, i * 16))) end
  return aes_encrypt(rk, xor16(x, last))
end

-- 128-EIA2 (TS 33.401 B.2.3): MAC-I = first 32 bits of CMAC(COUNT||BEARER||DIR||0^26||MESSAGE)
local function eia2(key, count, bearer, dir, msg)
  local m = spack(">I4B", count, (bearer << 3) | (dir << 2)) .. "\0\0\0" .. msg
  return aes_cmac(key, m):sub(1, 4)
end

-- 128-EEA2 (B.1.3): AES-CTR, counter block T1 = COUNT||BEARER||DIR||0^26 || 0^64
local function eea2(key, count, bearer, dir, data)
  local rk = round_keys(key)
  local hi = (count << 32) | (((bearer << 3) | (dir << 2)) << 24)
  local lo = 0
  local out = {}
  for i = 1, #data, 16 do
    local ks = aes_encrypt(rk, spack(">i8i8", hi, lo))
    local chunk = data:sub(i, i + 15)
    out[#out + 1] = xor_str(chunk, ks:sub(1, #chunk))
    lo = lo + 1
    if lo == 0 then hi = hi + 1 end
  end
  return table.concat(out)
end

local function mac_calc(alg, key, count, bearer, dir, msg)
  if alg == 2 then return eia2(key, count, bearer, dir, msg) end
  if alg == 0 then return "\0\0\0\0" end
  return nil  -- EIA1 / EIA3 not implemented
end

local ALG_NAME = { [0] = "EIA0/EEA0 (null)", "EIA1/EEA1 (SNOW 3G)", "EIA2/EEA2 (AES)", "EIA3/EEA3 (ZUC)" }

-------------------------------------------------------------------------------------------------- protocol
local p = Proto("lte_keys", "LTE security: keys and integrity")
local pf = {
  info      = ProtoField.string("lte_keys.info", "Info"),
  aka_type  = ProtoField.string("lte_keys.aka.type", "AKA used for"),
  rand      = ProtoField.string("lte_keys.rand", "RAND"),
  ck        = ProtoField.string("lte_keys.ck", "CK"),
  ik        = ProtoField.string("lte_keys.ik", "IK"),
  ctx       = ProtoField.uint16("lte_keys.ctx", "EPS security context #"),
  ksi       = ProtoField.uint8("lte_keys.eksi", "eKSI"),
  snid      = ProtoField.string("lte_keys.snid", "Serving network (SN id)"),
  sqnak     = ProtoField.string("lte_keys.sqn_xor_ak", "SQN xor AK"),
  kasme     = ProtoField.string("lte_keys.kasme", "K_ASME"),
  knasint   = ProtoField.string("lte_keys.knasint", "K_NASint"),
  knasenc   = ProtoField.string("lte_keys.knasenc", "K_NASenc"),
  kenb      = ProtoField.string("lte_keys.kenb", "K_eNB"),
  ulcount   = ProtoField.uint32("lte_keys.kenb_ul_nas_count", "UL NAS COUNT used for K_eNB"),
  krrcint   = ProtoField.string("lte_keys.krrcint", "K_RRCint"),
  krrcenc   = ProtoField.string("lte_keys.krrcenc", "K_RRCenc"),
  kupenc    = ProtoField.string("lte_keys.kupenc", "K_UPenc"),
  nas_ok    = ProtoField.bool("lte_keys.nas_mac_ok", "NAS MAC valid"),
  rrc_ok    = ProtoField.bool("lte_keys.rrc_mac_ok", "PDCP MAC-I valid"),
  count     = ProtoField.uint32("lte_keys.count", "COUNT"),
  dir       = ProtoField.string("lte_keys.direction", "Direction"),
  bearer    = ProtoField.uint8("lte_keys.bearer", "BEARER"),
  alg       = ProtoField.string("lte_keys.alg", "Algorithm"),
  mac_calc  = ProtoField.bytes("lte_keys.mac_calc", "Calculated MAC"),
  plain     = ProtoField.bytes("lte_keys.nas_plain", "Deciphered NAS message"),
}
p.fields = pf

local ex = {
  bad  = ProtoExpert.new("lte_keys.mac_bad", "Integrity check FAILED with every known key", expert.group.CHECKSUM, expert.severity.WARN),
  good = ProtoExpert.new("lte_keys.mac_good", "Integrity verified", expert.group.CHECKSUM, expert.severity.CHAT),
  nokey = ProtoExpert.new("lte_keys.no_key", "No key known for this message", expert.group.UNDECODED, expert.severity.NOTE),
  noalg = ProtoExpert.new("lte_keys.no_alg", "Algorithm not implemented (only EIA0/EIA2/EEA2)", expert.group.UNDECODED, expert.severity.NOTE),
  keys = ProtoExpert.new("lte_keys.keys", "Keys derived", expert.group.SECURITY, expert.severity.CHAT),
}
p.experts = { ex.bad, ex.good, ex.nokey, ex.noalg, ex.keys }

p.prefs.plmn = Pref.string("Serving network (MCC-MNC)", "",
  "For K_ASME. Empty: the last TAI / PLMN seen in the capture before the authentication")
p.prefs.max_overflow = Pref.uint("NAS COUNT overflow values to try", 4, "NAS COUNT = overflow*256 + SQN")
p.prefs.decipher = Pref.bool("Decipher NAS (EEA2)", true, "Show deciphered NAS messages, dissected")
p.prefs.use_store = Pref.bool("Remember K_ASME between captures", true,
  "Save every verified EPS context to the key store file and try stored contexts on captures without an AKA")
p.prefs.store_file = Pref.string("Key store file", "",
  "Empty: lte_keys_contexts.txt in the personal configuration folder. Holds K_ASME values: keep it private")
p.prefs.manual_kasme = Pref.string("Extra K_ASME values (hex)", "",
  "K_ASME values to try, 64 hex digits each, separated by spaces or commas")

local function F(name)
  local ok, f = pcall(Field.new, name)
  return ok and f or function() return nil end
end
local f = {
  sim_rand = F("gsm_sim.auth_rand"), sim_autn = F("gsm_sim.auth_autn"),
  sim_ck = F("gsm_sim.auth_ck"), sim_ik = F("gsm_sim.auth_ik"), sim_res = F("gsm_sim.auth_res"),
  dtap_rand = F("gsm_a.dtap.rand"), dtap_autn = F("gsm_a.dtap.autn"),
  emm_type = F("nas-eps.nas_msg_emm_type"), ksi = F("nas-eps.emm.nas_key_set_id"),
  nas = F("nas-eps"), toi = F("nas-eps.emm.toi"), toc = F("nas-eps.emm.toc"),
  tai_mcc = F("e212.tai.mcc"), tai_mnc = F("e212.tai.mnc"), mcc = F("e212.mcc"), mnc = F("e212.mnc"),
  pdcp = F("pdcp-lte"), pdcp_dir = F("pdcp-lte.direction"), pdcp_plane = F("pdcp-lte.plane"),
  pdcp_chan = F("pdcp-lte.channel-id"), rrc_smc = F("lte-rrc.securityModeCommand_element"),
  rrc_ia = F("lte-rrc.integrityProtAlgorithm"), rrc_ca = F("lte-rrc.cipheringAlgorithm"),
  ul_dcch = F("lte-rrc.UL_DCCH_Message_element"), dl_dcch = F("lte-rrc.DL_DCCH_Message_element"),
  gsmtap_ul = F("gsmtap.uplink"), iface = F("frame.interface_id"),
  log_str = F("gsmtap_log.string"),
}
local function all(fld) return { fld() } end
local function raw(fi) return fi and fi.range and fi.range:raw() or nil end

-------------------------------------------------------------------------------------------------- state
local S
local function reset()
  S = {
    pending_auth = {},   -- per SIM source: last AUTHENTICATE {rand, autn, frame}
    vectors = {},        -- rand(raw) -> {ck, ik, res, autn, frame_cmd, frame_rsp}
    challenges = {},     -- rand(raw) -> {kind="EPS"|"UMTS", autn, ksi, frame, plmn}
    contexts = {},       -- EPS security contexts, index = id
    as_contexts = {},    -- AS (RRC) key sets
    results = {},        -- frame number -> list of result records
    pending_nas = {},    -- protected NAS messages without a verdict yet
    nas_memo = {},
    plmn = nil,
    knas_cache = {},
    stored = {},         -- EPS contexts from the key store / preferences, not yet seen in this capture
    save = {},           -- hex(K_ASME) -> context to write to the key store
    save_order = {},
    dirty = false,
  }
end

-------------------------------------------------------------------------------------------------- key store
local function store_path()
  if p.prefs.store_file ~= "" then return p.prefs.store_file end
  return Dir.personal_config_path("lte_keys_contexts.txt")
end

local function now_utc() return os.date("!%Y-%m-%dT%H:%M:%SZ") end

local function remember(ctx)
  if not p.prefs.use_store or not ctx.kasme then return end
  local h = hex(ctx.kasme)
  local old = S.save[h]
  if old ~= ctx then
    if old then  -- same K_ASME seen again (e.g. a capture opened twice): keep the higher counts and first date
      ctx.saved = ctx.saved or old.saved
      ctx.store_counts = old.store_counts or { [0] = old.last_count[0], [1] = old.last_count[1] }
    else
      S.save_order[#S.save_order + 1] = h
    end
    S.save[h] = ctx
  end
  ctx.saved = ctx.saved or now_utc()
  S.dirty = true
end

-- register an EPS context that did not come from an AKA in this capture (key store, preferences, modem NV);
-- returns the context (an existing one when this K_ASME is already known, with the higher counts kept)
local function add_known(e)
  local h = hex(e.kasme)
  local o = S.save[h]
  if o then
    for d = 0, 1 do if (e.last_count[d] or -1) > (o.last_count[d] or -1) then o.last_count[d] = e.last_count[d] end end
    return o
  end
  e.stored, e.knas, e.ul_counts, e.frame_smc = true, {}, {}, 0
  S.stored[#S.stored + 1] = e
  S.save[h] = e
  S.save_order[#S.save_order + 1] = h
  return e
end

local function load_store()
  if not p.prefs.use_store then return end
  local fh = io.open(store_path(), "r")
  local add = add_known
  if fh then
    for line in fh:lines() do
      if not line:match("^%s*#") then
        local v = {}
        for k, x in line:gmatch("([%w_]+)=(%S+)") do v[k] = x end
        if v.kasme and #v.kasme == 64 and v.kasme:match("^%x+$") then
          add({ kasme = unhex(v.kasme), ksi = tonumber(v.eksi), plmn = v.plmn ~= "?" and v.plmn or nil,
                alg_int = tonumber(v.int), alg_enc = tonumber(v.enc), rand = v.rand and #v.rand == 32 and unhex(v.rand) or nil,
                last_count = { [0] = tonumber(v.ul), [1] = tonumber(v.dl) }, saved = v.saved, source = "key store" })
        end
      end
    end
    fh:close()
  end
  for h in p.prefs.manual_kasme:gmatch("%x+") do
    if #h == 64 and not S.save[h:lower()] then
      add({ kasme = unhex(h), last_count = {}, source = "preferences" })
      S.save[h:lower()].nosave = true
    end
  end
end

local function flush_store()
  if not S or not S.dirty or not p.prefs.use_store then return end
  local out = { "# lte_keys.lua key store: EPS security contexts (K_ASME) that verified NAS/RRC MACs.",
                "# One context per line. ul/dl = highest NAS COUNT seen. Contains secret keys: keep private." }
  for _, h in ipairs(S.save_order) do
    local c = S.save[h]
    if c and not c.nosave then
      local cnt = {}
      for d = 0, 1 do
        local a, b = c.last_count[d] or 0, (c.store_counts and c.store_counts[d]) or 0
        cnt[d] = math.max(a, b)
      end
      out[#out + 1] = string.format("kasme=%s eksi=%s plmn=%s int=%d enc=%d ul=%d dl=%d rand=%s saved=%s",
        h, tostring(c.ksi or "?"), c.plmn or "?", c.alg_int or 2, c.alg_enc or 2, cnt[0], cnt[1],
        c.rand and hex(c.rand) or "-", c.saved or now_utc())
    end
  end
  local fh = io.open(store_path(), "w")
  if fh then
    fh:write(table.concat(out, "\n"), "\n")
    fh:close()
    S.dirty = false
  end
end

-- contexts to try, most likely first: this capture's (newest first), then stored ones not yet seen here
local function each_ctx()
  local out = {}
  for ci = #S.contexts, 1, -1 do out[#out + 1] = S.contexts[ci] end
  for _, c in ipairs(S.stored) do if not c.id and not c.dup then out[#out + 1] = c end end
  return out
end

local function adopt(ctx, frame)
  if ctx.id then return end
  ctx.id = #S.contexts + 1
  S.contexts[ctx.id] = ctx
  ctx.frame_first = frame
end

reset()
function p.init()
  flush_store()
  reset()
  load_store()
end
local store_tap = Listener.new()
function store_tap.draw() flush_store() end

local function add_result(frame, r)
  local t = S.results[frame]
  if not t then t = {}; S.results[frame] = t end
  if r.key then  -- replace an earlier result for the same item (re-verification)
    for i, old in ipairs(t) do if old.key == r.key then t[i] = r; return end end
  end
  t[#t + 1] = r
end

local function snid_bytes(plmn)
  local mcc, mnc = plmn:match("^(%d%d%d)%-(%d%d%d?)$")
  if not mcc then return nil end
  local d = function(s, i) return tonumber(s:sub(i, i)) end
  local mnc3 = (#mnc == 3) and d(mnc, 3) or 0xF
  return schar((d(mcc, 2) << 4) | d(mcc, 1), (mnc3 << 4) | d(mcc, 3), (d(mnc, 2) << 4) | d(mnc, 1))
end

local function knas(ctx, alg)
  local c = ctx.knas[alg]
  if not c then
    c = { int = kdf(ctx.kasme, 0x15, "\2", schar(alg)):sub(17), enc = kdf(ctx.kasme, 0x15, "\1", schar(alg)):sub(17) }
    ctx.knas[alg] = c
  end
  return c
end

local verify_nas  -- forward

local function try_make_context(rand)
  local v, c = S.vectors[rand], S.challenges[rand]
  if not v or not c or c.kind ~= "EPS" or c.ctx then return end
  local plmn = (p.prefs.plmn ~= "" and p.prefs.plmn) or c.plmn
  local sn = plmn and snid_bytes(plmn)
  local ctx = { id = #S.contexts + 1, rand = rand, ck = v.ck, ik = v.ik, autn = c.autn, ksi = c.ksi,
                plmn = plmn, frame_req = c.frame, frame_sim = v.frame_rsp, knas = {}, ul_counts = {}, last_count = {} }
  if sn then
    ctx.kasme = kdf(v.ck .. v.ik, 0x10, sn, c.autn:sub(1, 6))
    local st = S.save[hex(ctx.kasme)]
    if st and st.stored and not st.id then st.dup = true end  -- the store already knows it: use this capture's copy
  end
  S.contexts[ctx.id] = ctx
  c.ctx = ctx.id
  for _, fr in ipairs({ c.frame, v.frame_rsp }) do
    add_result(fr, { key = "ctx", kind = "ctx", ctx = ctx })
  end
  -- re-check protected NAS messages that had no matching key yet
  if ctx.kasme then
    local still = {}
    for _, m in ipairs(S.pending_nas) do
      if not verify_nas(m.frame, m.raw, m.dirs, m.key, true) then still[#still + 1] = m end
    end
    S.pending_nas = still
  end
end

-------------------------------------------------------------------------------------------------- AKA tracking
local function collect_aka(pinfo)
  local frame = pinfo.number
  local src = tostring((f.iface() or {}).value or 0)
  -- SIM side: AUTHENTICATE command (RAND, AUTN) ...
  local srand, sautn = f.sim_rand(), f.sim_autn()
  if srand and sautn then
    S.pending_auth[src] = { rand = raw(srand), autn = raw(sautn), frame = frame }
  end
  -- ... and the GET RESPONSE carrying RES/CK/IK, paired with the last AUTHENTICATE on the same source
  local sck, sik = f.sim_ck(), f.sim_ik()
  if sck and sik and S.pending_auth[src] then
    local a = S.pending_auth[src]
    S.pending_auth[src] = nil
    if not S.vectors[a.rand] then
      S.vectors[a.rand] = { ck = raw(sck), ik = raw(sik), res = raw(f.sim_res()), autn = a.autn,
                            frame_cmd = a.frame, frame_rsp = frame }
    end
    add_result(frame, { key = "vec", kind = "vec", rand = a.rand })
    try_make_context(a.rand)
  end
  -- network side: challenges. EMM Authentication request (0x52) => EPS; dtap RAND without nas-eps => MM/GMM
  local nrand, nautn = f.dtap_rand(), f.dtap_autn()
  if nrand and nautn and not srand then
    local eps = false
    for _, t in ipairs(all(f.emm_type)) do if t.value == 0x52 then eps = true end end
    local r = raw(nrand)
    if not S.challenges[r] then
      local ksi = f.ksi()
      S.challenges[r] = { kind = eps and "EPS" or "UMTS", autn = raw(nautn), frame = frame,
                          ksi = ksi and ksi.value, plmn = S.plmn }
    end
    add_result(frame, { key = "chal", kind = "chal", rand = r })
    try_make_context(r)
  end
end

local function collect_plmn()
  local mcc, mnc = f.tai_mcc(), f.tai_mnc()
  if not (mcc and mnc) then mcc, mnc = f.mcc(), f.mnc() end
  if mcc and mnc then S.plmn = tostring(mcc.value) .. "-" .. tostring(mnc.value) end
end

-------------------------------------------------------------------------------------------------- NAS
-- raw: complete security-protected NAS message. dirs: directions to try, most likely first.
-- Returns true when a verdict (valid) was reached.
verify_nas = function(frame, rawmsg, dirs, key, retry)
  local b1 = sbyte(rawmsg, 1)
  local shdr, pd = b1 >> 4, b1 & 0x0f
  local mac, sqn, msg = rawmsg:sub(2, 5), sbyte(rawmsg, 6), rawmsg:sub(6)
  local memo = S.nas_memo[rawmsg]
  if memo == nil or retry then
    memo = false
    local noalg = false
    for _, ctx in ipairs(each_ctx()) do
      if ctx.kasme then
        local algs = ctx.alg_int and { ctx.alg_int } or { 2, 0 }
        for _, alg in ipairs(algs) do
          local k = knas(ctx, alg).int
          for _, dir in ipairs(dirs) do
            -- overflow values: 0.. and around the highest count seen (stored contexts can be far along)
            local ovfs, seen = {}, {}
            local b = (ctx.last_count[dir] or 0) // 256
            for o = 0, p.prefs.max_overflow - 1 do
              for _, x in ipairs({ o, b - 1 + o }) do
                if x >= 0 and not seen[x] then seen[x] = true; ovfs[#ovfs + 1] = x end
              end
            end
            for _, ovf in ipairs(ovfs) do
              local count = ovf * 256 + sqn
              local m = mac_calc(alg, k, count, 0, dir, msg)
              if m == nil then noalg = true
              elseif m == mac and not (alg == 0 and mac ~= "\0\0\0\0") then
                memo = { ctx = ctx, alg = alg, dir = dir, count = count, mac = m }
                goto found
              end
            end
          end
        end
      end
    end
    ::found::
    if memo then
      local ctx = memo.ctx
      local first = not ctx.id
      adopt(ctx, frame)
      if first then add_result(frame, { key = "ctx", kind = "ctx", ctx = ctx }) end
      if memo.dir == 0 then ctx.ul_counts[memo.count] = true end
      ctx.last_count = ctx.last_count or {}
      if memo.count > (ctx.last_count[memo.dir] or -1) then ctx.last_count[memo.dir] = memo.count end
      remember(ctx)
    elseif noalg then
      memo = "noalg"
    end
    S.nas_memo[rawmsg] = memo
  end
  if memo and memo ~= "noalg" then
    local r = { key = key, kind = "nas", ok = true, ctx = memo.ctx, alg = memo.alg, dir = memo.dir,
                count = memo.count, shdr = shdr, mac = mac }
    -- SMC: remember the selected algorithms of this (now verified) context
    if shdr == 3 and sbyte(rawmsg, 8) == 0x5d then
      local algs = sbyte(rawmsg, 9)
      memo.ctx.alg_enc, memo.ctx.alg_int = (algs >> 4) & 7, algs & 7
      memo.ctx.frame_smc = frame
    end
    if (shdr == 2 or shdr == 4) and p.prefs.decipher then
      local ctx = memo.ctx
      local ea = ctx.alg_enc or 2
      if ea == 2 then r.plain = eea2(knas(ctx, 2).enc, memo.count, 0, memo.dir, rawmsg:sub(7))
      elseif ea == 0 then r.plain = rawmsg:sub(7) end
    end
    add_result(frame, r)
    return true
  end
  -- Without any context activated by a verified NAS SMC before this frame, the message is most likely
  -- protected with a context from before the capture (e.g. the UE's answer to a new AKA still uses the old one).
  local activated = false
  for _, ctx in ipairs(S.contexts) do
    if ctx.frame_smc and ctx.frame_smc <= frame then activated = true end
  end
  add_result(frame, { key = key, kind = "nas", ok = false, shdr = shdr, mac = mac,
                      nokey = (#S.contexts == 0 and #S.stored == 0), stale = not activated, noalg = (memo == "noalg") })
  return false
end

-- SERVICE REQUEST (security header type 12, TS 24.301 8.2.25): KSI+SN(5 bits) and a short MAC = the two
-- least significant octets of NAS-MAC computed over the first two octets with the UL NAS COUNT.
local function verify_service_request(frame, rawmsg, key)
  local sn = sbyte(rawmsg, 2) & 0x1f
  local smac, msg = rawmsg:sub(3, 4), rawmsg:sub(1, 2)
  for _, ctx in ipairs(each_ctx()) do
    if ctx.kasme and ctx.frame_smc and ctx.frame_smc < frame then
      local alg = ctx.alg_int or 2
      local k = knas(ctx, alg).int
      local base = (ctx.last_count and ctx.last_count[0]) or 0
      for count = base - (base % 32) + sn, base + 32 * p.prefs.max_overflow * 8, 32 do
        local m = mac_calc(alg, k, count, 0, 0, msg)
        if m and m:sub(3, 4) == smac then
          local first = not ctx.id
          adopt(ctx, frame)
          if first then add_result(frame, { key = "ctx", kind = "ctx", ctx = ctx }) end
          ctx.ul_counts[count] = true
          ctx.last_count[0] = count
          remember(ctx)
          add_result(frame, { key = key, kind = "nas", ok = true, ctx = ctx, alg = alg, dir = 0, count = count,
                              shdr = 12, mac = smac })
          return true
        end
      end
    end
  end
  add_result(frame, { key = key, kind = "nas", ok = false, shdr = 12, mac = smac,
                      nokey = (#S.contexts == 0 and #S.stored == 0), stale = true })
  return false
end

-- "modem NV EPS context: kasme=<64 hex> eksi= ul= dl= int= enc= ..." (GSMTAP log written by scat_extcap,
-- read from the modem's NV item /nvm/alpha/modem/nas/lte_nas_emm_eps_native_context with AT+QNVFR).
-- The modem writes its live context back to NV only now and then (e.g. at detach), so a marker can come
-- after the messages that used it: earlier unverified NAS messages are checked again.
local function collect_nv(pinfo)
  local fi = f.log_str()
  if not fi then return end
  local s = tostring(fi.value)
  local k = s:match("modem NV EPS context: kasme=(%x+)")
  if not k or #k ~= 64 then return end
  local v = {}
  for a, b in s:gmatch("([%w_]+)=(%S+)") do v[a] = b end
  local ul, dl = tonumber(v.ul), tonumber(v.dl)
  local known = S.save[k:lower()] ~= nil
  local e = add_known({ kasme = unhex(k), last_count = { [0] = ul, [1] = dl }, source = "modem NV" })
  e.ksi = tonumber(v.eksi) or e.ksi
  e.alg_int, e.alg_enc = tonumber(v.int) or e.alg_int, tonumber(v.enc) or e.alg_enc
  e.source = string.format("modem NV (AT+QNVFR, frame %d)", pinfo.number)
  e.nv_frame = e.nv_frame or pinfo.number
  add_result(pinfo.number, { kind = "nv", ctx = e, ul = ul, dl = dl, ksi = tonumber(v.eksi) })
  if not known then
    local still = {}
    for _, m in ipairs(S.pending_nas) do
      if not verify_nas(m.frame, m.raw, m.dirs, m.key, true) then still[#still + 1] = m end
    end
    S.pending_nas = still
  end
end

local function collect_nas(pinfo)
  local list = all(f.nas)
  if #list == 0 then return end
  local dirs = { 1, 0 }
  if f.ul_dcch() or (f.gsmtap_ul() and f.gsmtap_ul().value ~= 0) then dirs = { 0, 1 } end
  for i, fi in ipairs(list) do
    local r = raw(fi)
    if r and #r >= 4 then
      local b1 = sbyte(r, 1)
      local shdr, pd = b1 >> 4, b1 & 0x0f
      if pd == 7 and shdr == 12 and #r == 4 then
        verify_service_request(pinfo.number, r, "nas" .. i)
      elseif pd == 7 and shdr >= 1 and shdr <= 4 and #r >= 7 then
        local key = "nas" .. i
        if not verify_nas(pinfo.number, r, dirs, key) then
          S.pending_nas[#S.pending_nas + 1] = { frame = pinfo.number, raw = r, dirs = dirs, key = key }
          if #S.pending_nas > 300 then table.remove(S.pending_nas, 1) end
        end
      end
    end
  end
end

-------------------------------------------------------------------------------------------------- PDCP / RRC
local function as_keys(ctx, ulcount, ia, ca)
  local kenb = kdf(ctx.kasme, 0x11, spack(">I4", ulcount))
  return {
    ctx = ctx, ul_count = ulcount, ia = ia, ca = ca, kenb = kenb,
    krrcint = kdf(kenb, 0x15, "\4", schar(ia)):sub(17),
    krrcenc = kdf(kenb, 0x15, "\3", schar(ca)):sub(17),
    kupenc = kdf(kenb, 0x15, "\5", schar(ca)):sub(17),
  }
end

local function collect_pdcp(pinfo)
  local fi = f.pdcp()
  local plane = f.pdcp_plane()
  if not fi or not plane or plane.value ~= 1 then return end  -- signalling plane only
  local r = raw(fi)
  if not r or #r < 5 then return end
  local dirf, chan = f.pdcp_dir(), f.pdcp_chan()
  local dir = dirf and dirf.value or 1
  local srb = chan and chan.value or 1
  local mac = r:sub(-4)
  local body = r:sub(1, -5)
  local sn = sbyte(r, 1) & 0x1f
  local frame = pinfo.number
  if mac == "\0\0\0\0" then
    add_result(frame, { key = "pdcp", kind = "pdcp", zero = true })
    return
  end
  local bearers = { srb - 1 }
  for b = 0, 2 do if b ~= srb - 1 then bearers[#bearers + 1] = b end end

  if f.rrc_smc() and dir == 1 then
    local ia = f.rrc_ia() and f.rrc_ia().value or 2
    local ca = f.rrc_ca() and f.rrc_ca().value or 2
    if ia ~= 2 and ia ~= 0 then
      add_result(frame, { key = "pdcp", kind = "pdcp", ok = false, noalg = true }); return
    end
    for _, ctx in ipairs(each_ctx()) do
      if ctx.kasme then
        local cands, seen = {}, {}
        local function add(c) if not seen[c] then seen[c] = true; cands[#cands + 1] = c end end
        local ul = {}
        for c in pairs(ctx.ul_counts) do ul[#ul + 1] = c end
        table.sort(ul, function(a, b) return a > b end)
        for _, c in ipairs(ul) do add(c); add(c + 1) end
        if ctx.last_count[0] then for c = ctx.last_count[0], ctx.last_count[0] + 8 do add(c) end end
        for c = 0, 31 do add(c) end
        for _, c in ipairs(cands) do
          local ks = as_keys(ctx, c, ia, ca)
          for hfn = 0, 1 do
            local count = (hfn << 5) | sn
            if mac_calc(ia, ks.krrcint, count, bearers[1], 1, body) == mac then
              local first = not ctx.id
              adopt(ctx, frame)
              if first then add_result(frame, { key = "ctx", kind = "ctx", ctx = ctx }) end
              if c > (ctx.last_count[0] or -1) then ctx.last_count[0] = c end
              remember(ctx)
              ks.frame = frame
              S.as_contexts[#S.as_contexts + 1] = ks
              add_result(frame, { key = "pdcp", kind = "pdcp", ok = true, as = ks, count = count,
                                  bearer = bearers[1], dir = 1, smc = true })
              return
            end
          end
        end
      end
    end
    add_result(frame, { key = "pdcp", kind = "pdcp", ok = false, nokey = (#S.contexts == 0 and #S.stored == 0), smc = true })
    return
  end

  for ai = #S.as_contexts, math.max(1, #S.as_contexts - 3), -1 do
    local ks = S.as_contexts[ai]
    for _, bearer in ipairs(bearers) do
      for hfn = 0, 3 do
        local count = (hfn << 5) | sn
        if mac_calc(ks.ia, ks.krrcint, count, bearer, dir, body) == mac then
          add_result(frame, { key = "pdcp", kind = "pdcp", ok = true, as = ks, count = count, bearer = bearer, dir = dir })
          return
        end
      end
    end
  end
  add_result(frame, { key = "pdcp", kind = "pdcp", ok = false, nokey = (#S.as_contexts == 0) })
end

-------------------------------------------------------------------------------------------------- display
local function bytes_item(tree, field, s) if s then tree:add(field, hex(s)) end end
local DIR = { [0] = "uplink", [1] = "downlink" }

local function show_ctx(tree, ctx, pinfo)
  if ctx.stored then
    local t = tree:add(p, string.format("EPS security context #%d (eKSI %s): K_ASME from the %s%s, no AKA in this capture",
      ctx.id, tostring(ctx.ksi or "?"), ctx.source, ctx.saved and (", first seen " .. ctx.saved) or ""))
    t:add(pf.ctx, ctx.id)
    if ctx.ksi then t:add(pf.ksi, ctx.ksi) end
    t:add(pf.snid, ctx.plmn or "unknown")
    bytes_item(t, pf.rand, ctx.rand)
    bytes_item(t, pf.kasme, ctx.kasme)
    local alg = ctx.alg_int or 2
    bytes_item(t, pf.knasint, knas(ctx, alg).int); bytes_item(t, pf.knasenc, knas(ctx, ctx.alg_enc or 2).enc)
    t:add(pf.alg, string.format("integrity %s, ciphering %s (as stored)", ALG_NAME[alg] or alg, ALG_NAME[ctx.alg_enc or 2] or "?"))
    t:add(pf.info, string.format("Re-used without a new AKA: first matched in frame %d", ctx.frame_first or 0))
    t:add_proto_expert_info(ex.keys, string.format("EPS context #%d: stored K_ASME re-used", ctx.id))
    return
  end
  local t = tree:add(p, string.format("EPS security context #%d (eKSI %s, from AKA RAND %s...)",
    ctx.id, tostring(ctx.ksi), hex(ctx.rand):sub(1, 12)))
  t:add(pf.ctx, ctx.id)
  if ctx.ksi then t:add(pf.ksi, ctx.ksi) end
  t:add(pf.snid, ctx.plmn or "unknown")
  bytes_item(t, pf.rand, ctx.rand); bytes_item(t, pf.ck, ctx.ck); bytes_item(t, pf.ik, ctx.ik)
  bytes_item(t, pf.sqnak, ctx.autn:sub(1, 6))
  if not ctx.kasme then
    t:add(pf.info, "No serving network PLMN known: set it in the lte_keys preferences")
    return
  end
  bytes_item(t, pf.kasme, ctx.kasme)
  local alg = ctx.alg_int or 2
  local kn = knas(ctx, alg)
  local kenc = knas(ctx, ctx.alg_enc or 2)
  bytes_item(t, pf.knasint, kn.int); bytes_item(t, pf.knasenc, kenc.enc)
  t:add(pf.alg, string.format("integrity %s, ciphering %s%s", ALG_NAME[alg] or alg,
    ALG_NAME[ctx.alg_enc or 2] or "?", ctx.frame_smc and string.format(" (from NAS SMC, frame %d)", ctx.frame_smc) or " (assumed until NAS SMC is seen)"))
  t:add(pf.info, string.format("Network challenge in frame %d, SIM answer in frame %s", ctx.frame_req, tostring(ctx.frame_sim)))
  t:add_proto_expert_info(ex.keys, string.format("EPS context #%d: K_ASME derived", ctx.id))
end

local nas_plain_dissector = Dissector.get("nas-eps_plain")

function p.dissector(tvb, pinfo, tree)
  if not pinfo.visited then
    collect_nv(pinfo)
    collect_plmn()
    collect_aka(pinfo)
    collect_nas(pinfo)
    collect_pdcp(pinfo)
  end
  local res = S.results[pinfo.number]
  if not res then return end
  local root = tree:add(p)
  for _, r in ipairs(res) do
    if r.kind == "vec" then
      local c = S.challenges[r.rand]
      local v = S.vectors[r.rand]
      local t = root:add(p, "USIM authentication result (CK, IK)")
      bytes_item(t, pf.rand, r.rand); bytes_item(t, pf.ck, v.ck); bytes_item(t, pf.ik, v.ik)
      if not c then
        t:add(pf.aka_type, "unknown (no network challenge with this RAND in the capture)")
      elseif c.kind == "EPS" then
        t:add(pf.aka_type, "EPS"):append_text(string.format(" (EMM Authentication request, frame %d)", c.frame))
      else
        t:add(pf.aka_type, "UMTS"):append_text(string.format(" (MM/GMM Authentication request, frame %d): not used for EPS keys", c.frame))
      end
    elseif r.kind == "chal" then
      local c = S.challenges[r.rand]
      local t = root:add(p, string.format("%s authentication challenge", c.kind))
      bytes_item(t, pf.rand, r.rand)
      t:add(pf.aka_type, c.kind)
      if not S.vectors[r.rand] then t:add(pf.info, "No SIM answer (CK/IK) with this RAND in the capture") end
    elseif r.kind == "ctx" then
      show_ctx(root, r.ctx, pinfo)
    elseif r.kind == "nv" then
      local c = r.ctx
      local t = root:add(p, string.format("Stored EPS security context read from modem NV (eKSI %s, NAS COUNT UL %s DL %s)",
        tostring(r.ksi or "?"), tostring(r.ul), tostring(r.dl)))
      if r.ksi then t:add(pf.ksi, r.ksi) end
      bytes_item(t, pf.kasme, c.kasme)
      bytes_item(t, pf.knasint, knas(c, c.alg_int or 2).int); bytes_item(t, pf.knasenc, knas(c, c.alg_enc or 2).enc)
      t:add(pf.alg, string.format("integrity %s, ciphering %s (from NV)", ALG_NAME[c.alg_int or 2] or "?", ALG_NAME[c.alg_enc or 2] or "?"))
      t:add(pf.info, c.id and string.format("Used as EPS context #%d, first matched in frame %d", c.id, c.frame_first or 0)
        or "No protected message in this capture used this context (yet)")
      t:add_proto_expert_info(ex.keys, "K_ASME read from modem NV")
    elseif r.kind == "nas" then
      if r.ok then
        local t = root:add(p, string.format("NAS MAC 0x%s verified: context #%d, %s, COUNT %d",
          hex(r.mac), r.ctx.id, DIR[r.dir], r.count))
        t:add(pf.nas_ok, true); t:add(pf.ctx, r.ctx.id); t:add(pf.count, r.count)
        t:add(pf.dir, DIR[r.dir]); t:add(pf.alg, ALG_NAME[r.alg])
        t:add_proto_expert_info(ex.good)
        if r.plain and #r.plain > 0 then
          local ptvb = ByteArray.new(hex(r.plain)):tvb("Deciphered NAS")
          t:add(pf.plain, ptvb:range())
          if nas_plain_dissector then
            pcall(function() nas_plain_dissector:call(ptvb, pinfo, t) end)
          end
        end
        if r.shdr == 3 and r.ctx.frame_smc == pinfo.number then show_ctx(root, r.ctx, pinfo) end
      else
        local t = root:add(p, string.format("NAS MAC 0x%s not verified", hex(r.mac)))
        t:add(pf.nas_ok, false)
        if r.noalg then t:add_proto_expert_info(ex.noalg)
        elseif r.nokey then t:add_proto_expert_info(ex.nokey, "No EPS security context known (no EPS AKA with CK/IK before this point)")
        elseif r.stale then t:add_proto_expert_info(ex.nokey, "No known context matches; none is active yet, so this message most likely uses a security context from before the capture (open a capture with its AKA once to add it to the key store)")
        else t:add_proto_expert_info(ex.bad) end
      end
    elseif r.kind == "pdcp" then
      if r.zero then
        root:add(p, "PDCP MAC-I is zero: AS integrity not active yet")
      elseif r.ok then
        local ks = r.as
        local t = root:add(p, string.format("PDCP MAC-I verified: AS keys of context #%d (K_eNB from UL NAS COUNT %d), %s, bearer %d, COUNT %d",
          ks.ctx.id, ks.ul_count, DIR[r.dir], r.bearer, r.count))
        t:add(pf.rrc_ok, true); t:add(pf.ctx, ks.ctx.id); t:add(pf.count, r.count); t:add(pf.bearer, r.bearer)
        t:add(pf.dir, DIR[r.dir])
        t:add_proto_expert_info(ex.good)
        if r.smc then
          local k = root:add(p, string.format("AS keys (RRC SecurityModeCommand, context #%d)", ks.ctx.id))
          k:add(pf.ulcount, ks.ul_count)
          bytes_item(k, pf.kenb, ks.kenb); bytes_item(k, pf.krrcint, ks.krrcint)
          bytes_item(k, pf.krrcenc, ks.krrcenc); bytes_item(k, pf.kupenc, ks.kupenc)
          k:add(pf.alg, string.format("integrity %s, ciphering %s", ALG_NAME[ks.ia] or ks.ia, ALG_NAME[ks.ca] or ks.ca))
          k:add_proto_expert_info(ex.keys, "K_eNB and RRC/UP keys derived")
        end
      else
        local t = root:add(p, "PDCP MAC-I not verified")
        t:add(pf.rrc_ok, false)
        if r.noalg then t:add_proto_expert_info(ex.noalg)
        elseif r.nokey then t:add_proto_expert_info(ex.nokey, "No AS keys known (no verified RRC SecurityModeCommand before this point)")
        else t:add_proto_expert_info(ex.bad) end
      end
    end
  end
end

register_postdissector(p, true)

-------------------------------------------------------------------------------------------------- key list (GUI)
local function key_report()
  local out = { "LTE security contexts derived from this capture (lte_keys.lua " .. VERSION .. ")", "" }
  for rand, c in pairs(S.challenges) do
    if c.kind ~= "EPS" and S.vectors[rand] then
      out[#out + 1] = string.format("UMTS (MM/GMM) AKA, frame %d, RAND %s: CK/IK not used for EPS", c.frame, hex(rand))
    end
  end
  out[#out + 1] = ""
  for _, ctx in ipairs(S.contexts) do
    if ctx.stored then
      out[#out + 1] = string.format("EPS context #%d  eKSI %s  SN %s  K_ASME from the %s (no AKA in this capture), first used frame %d",
        ctx.id, tostring(ctx.ksi or "?"), tostring(ctx.plmn), ctx.source, ctx.frame_first or 0)
    else
      out[#out + 1] = string.format("EPS context #%d  eKSI %s  SN %s  challenge frame %d, SIM frame %s",
        ctx.id, tostring(ctx.ksi), tostring(ctx.plmn), ctx.frame_req, tostring(ctx.frame_sim))
      out[#out + 1] = "  RAND     " .. hex(ctx.rand)
      out[#out + 1] = "  CK       " .. hex(ctx.ck)
      out[#out + 1] = "  IK       " .. hex(ctx.ik)
    end
    if ctx.kasme then
      out[#out + 1] = "  K_ASME   " .. hex(ctx.kasme)
      out[#out + 1] = "  K_NASint " .. hex(knas(ctx, ctx.alg_int or 2).int) .. "  (" .. (ALG_NAME[ctx.alg_int or 2]) .. ")"
      out[#out + 1] = "  K_NASenc " .. hex(knas(ctx, ctx.alg_enc or 2).enc)
    end
    for _, ks in ipairs(S.as_contexts) do
      if ks.ctx == ctx then
        out[#out + 1] = string.format("  RRC SMC frame %d: K_eNB (UL NAS COUNT %d) %s", ks.frame, ks.ul_count, hex(ks.kenb))
        out[#out + 1] = "    K_RRCint " .. hex(ks.krrcint) .. "   K_RRCenc " .. hex(ks.krrcenc) .. "   K_UPenc " .. hex(ks.kupenc)
      end
    end
    out[#out + 1] = ""
  end
  return table.concat(out, "\n")
end

if gui_enabled() then
  register_menu("LTE keys/Show derived keys", function()
    local w = TextWindow.new("LTE keys")
    w:set(key_report())
  end, MENU_TOOLS_UNSORTED)
end

-- Self-test hook for development: LTE_KEYS_SELFTEST=1 tshark -X lua_script:lte_keys.lua -r any.pcap -c 1
if os.getenv("LTE_KEYS_SELFTEST") then
  print("sha256('abc')  " .. hex(sha256("abc")))
  print("hmac           " .. hex(hmac_sha256(srep("\11", 20), "Hi There")))
  print("aes fips197    " .. hex(aes_encrypt(aes_expand(unhex("000102030405060708090a0b0c0d0e0f")), unhex("00112233445566778899aabbccddeeff"))))
  print("cmac rfc4493   " .. hex(aes_cmac(unhex("2b7e151628aed2a6abf7158809cf4f3c"), unhex("6bc1bee22e409f96e93d7e117393172a"))))
  print("cmac empty     " .. hex(aes_cmac(unhex("2b7e151628aed2a6abf7158809cf4f3c"), "")))
  -- 33.401 C.2 128-EIA2 test set 1
  print("eia2 set1      " .. hex(eia2(unhex("d3c5d592327fb11c4035c6680af8c6d1"), 0x398a59b4, 0x1a, 1, unhex("484583d5afe082ae"))))
  -- 33.401 C.1 128-EEA2 test set 1 (first 16 bytes)
  print("eea2 set1      " .. hex(eea2(unhex("d3c5d592327fb11c4035c6680af8c6d1"), 0x398a59b4, 0x15, 1,
    unhex("981ba6824c1bfb1ab485472029b71d808ce33e2cc3c0b5fc1f3de8a6dc66b1f0")):sub(1, 32)))
end
