"""Show the RAM layout around a known K_ASME with all key material masked.
usage: ctx_layout.py <dump> <store> <ctx_index>"""
import sys, re, hmac, hashlib
dump = open(sys.argv[1], 'rb').read()
lines = [l for l in open(sys.argv[2]) if 'kasme=' in l]
L = lines[int(sys.argv[3])]
k = bytes.fromhex(re.search(r'kasme=([0-9a-fA-F]{64})', L).group(1))
meta = {m.group(1): m.group(2) for m in re.finditer(r'(\w+)=(\S+)', L) if m.group(1) not in ('kasme', 'rand')}
print('store meta (non-secret):', meta)
BASE = 0x82700000
off = dump.find(k)


def kdf(key, fc, *params):
    s = bytes([fc])
    for p in params:
        s += p + len(p).to_bytes(2, 'big')
    return hmac.new(key, s, hashlib.sha256).digest()


secrets = {'KASME': k}
for alg in range(0, 4):
    secrets['NASenc%d' % alg] = kdf(k, 0x15, b'\x01', bytes([alg]))[16:]
    secrets['NASint%d' % alg] = kdf(k, 0x15, b'\x02', bytes([alg]))[16:]
found = {}
for name, v in secrets.items():
    j, hits = 0, []
    while True:
        j = dump.find(v, j)
        if j < 0: break
        hits.append(j); j += 1
    if hits:
        found[name] = hits
        print('%-8s %d hit(s): %s' % (name, len(hits), ', '.join('0x%08x (rel %+d)' % (BASE + h, h - off) for h in hits[:6])))
# masked hexdump around K_ASME
mask = bytearray(len(dump[off - 256: off + 512]))
lo = off - 256
for name, hits in found.items():
    for h in hits:
        for t in range(h, h + len(secrets[name])):
            if lo <= t < lo + len(mask): mask[t - lo] = 1
print('\nmasked hexdump (KK = key bytes), relative to K_ASME:')
for r in range(0, len(mask), 16):
    row = dump[lo + r: lo + r + 16]
    print('%+5d  ' % (r - 256) + ' '.join('KK' if mask[r + i] else '%02x' % row[i] for i in range(len(row))))
