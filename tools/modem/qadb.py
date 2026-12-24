"""Compute candidate Quectel ADB unlock codes for an AT+QADBKEY? challenge (pure-Python md5crypt).
usage: qadb.py <challenge>"""
import hashlib, sys

ITOA64 = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'


def md5crypt(pw: bytes, salt: bytes, magic=b'$1$') -> str:
    salt = salt[:8]
    alt = hashlib.md5(pw + salt + pw).digest()
    ctx = pw + magic + salt
    n = len(pw)
    while n > 0:
        ctx += alt[:min(16, n)]
        n -= 16
    i = len(pw)
    while i:
        ctx += b'\x00' if i & 1 else pw[:1]
        i >>= 1
    final = hashlib.md5(ctx).digest()
    for i in range(1000):
        c = b''
        c += pw if i & 1 else final
        if i % 3: c += salt
        if i % 7: c += pw
        c += final if i & 1 else pw
        final = hashlib.md5(c).digest()

    def to64(v, n):
        s = ''
        for _ in range(n):
            s += ITOA64[v & 0x3f]
            v >>= 6
        return s
    f = final
    out = ''
    for a, b, c in ((0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)):
        out += to64((f[a] << 16) | (f[b] << 8) | f[c], 4)
    out += to64(f[11], 2)
    return (magic + salt + b'$').decode() + out


key = sys.argv[1]
h = md5crypt(b'SH_adb_quectel', key.encode())
print('md5crypt:', h)
print('AT+QADBKEY="%s"' % h[12:28])
# self-check against OpenSSL's md5crypt (`openssl passwd -1 -salt saltsalt password`)
assert md5crypt(b'password', b'saltsalt') == '$1$saltsalt$qjXMvbEw8oaL.CzflDtaK/', 'md5crypt self-test failed'
