"""Search a modem RAM dump for the K_ASMEs stored in the lte_keys key store. Prints offsets only, never keys.
usage: find_kasme.py <dump> <store>"""
import sys, re
dump = open(sys.argv[1], 'rb').read()
ctxs = []
for line in open(sys.argv[2]):
    m = re.search(r'kasme=([0-9a-fA-F]{64})', line)
    if m:
        saved = re.search(r'saved=(\S+)', line)
        ctxs.append((bytes.fromhex(m.group(1)), saved.group(1) if saved else '?'))
print('store contexts:', len(ctxs), ' dump bytes:', len(dump))
BASE = 0x82700000
for i, (k, saved) in enumerate(ctxs):
    for label, pat in (('as-is', k), ('reversed', k[::-1])):
        offs, s = [], 0
        while True:
            j = dump.find(pat, s)
            if j < 0: break
            offs.append(j); s = j + 1
        if offs:
            print('ctx #%d (saved %s) %s: %d hit(s) at %s' % (i, saved, label, len(offs), ', '.join('0x%08x' % (BASE + o) for o in offs[:8])))
    # partial: first 16 bytes only (in case of split storage)
    if dump.find(k[:16]) >= 0 and dump.find(k) < 0:
        print('ctx #%d: first half found alone at 0x%08x' % (i, BASE + dump.find(k[:16])))
print('done')
