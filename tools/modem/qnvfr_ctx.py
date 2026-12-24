"""Try AT+QNVFR on candidate paths of the EPS native context item; report length and key match only (masked).
usage: qnvfr_ctx.py COMx <store>"""
import sys, re, time, serial
port, store = sys.argv[1], sys.argv[2]
known = [bytes.fromhex(m.group(1)) for m in re.finditer(r'kasme=([0-9a-fA-F]{64})', open(store).read())]
names = ['lte_nas_emm_eps_native_context', 'lte_nas_eps_loci']
dirs = ['/nvm/alpha/modem/nas/', '/nvm/alpha/item_file/', '/nvm/alpha/', '/nv/item_files/modem/nas/', '/nv/item_files/modem/lte/nas/',
        '/nv/reg_files/modem/nas/', '/nv/reg_files/modem/lte/nas/', '/nvm/num/', '/', '/nv/item_files/lte/nas/']
s = serial.Serial(port, 115200, timeout=0.3)


def at(cmd):
    s.reset_input_buffer(); s.write(cmd.encode() + b'\r')
    buf, t = b'', time.time()
    while time.time() - t < 4:
        buf += s.read(4096)
        if b'\r\nOK\r\n' in buf or b'ERROR' in buf: break
    return buf.decode(errors='replace')


for n in names:
    for d in dirs:
        path = d + n
        r = at('AT+QNVFR="%s"' % path)
        m = re.search(r'\+QNVFR:\s*([0-9A-Fa-f]+)', r)
        if not m:
            err = re.search(r'(\+CME ERROR: *\d+|ERROR)', r)
            print('%-55s %s' % (path, err.group(1) if err else '?')); continue
        data = bytes.fromhex(m.group(1))
        hit = [i for i, k in enumerate(known) if k in data]
        desc = 'len %d' % len(data)
        if n.endswith('context') and len(data) >= 44:
            desc += ', ul=%d dl=%d eksi=%d alg=%d/%d' % (int.from_bytes(data[32:36], 'little'), int.from_bytes(data[36:40], 'little'), data[40], data[42], data[43])
        print('%-55s OK %s  KASME match store ctx: %s' % (path, desc, hit or 'none'))
        if n.endswith('loci'):
            print('    loci bytes: %s' % data.hex())

