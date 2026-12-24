"""Push a file to the modem over the ADB sync protocol with an explicit file mode.

`adb push` on this firmware created /system/bin/sh with mode 0666, so the file could not be executed.
This client talks to the local adb server (127.0.0.1:5037) and sends SEND "<path>,<mode>" itself.
usage: syncpush.py <local file> <remote path> [octal mode, default 755]"""
import socket, struct, sys


def adb(s, msg):
    s.sendall(b'%04x' % len(msg) + msg)
    r = s.recv(4)
    if r != b'OKAY':
        raise SystemExit('adb said %r %r' % (r, s.recv(256)))


mode = int(sys.argv[3], 8) if len(sys.argv) > 3 else 0o755
s = socket.create_connection(('127.0.0.1', 5037))
adb(s, b'host:transport-any')
adb(s, b'sync:')
data = open(sys.argv[1], 'rb').read()
path = ('%s,%d' % (sys.argv[2], 0o100000 | mode)).encode()
s.sendall(b'SEND' + struct.pack('<I', len(path)) + path)
for i in range(0, len(data), 64 * 1024):  # sync DATA chunks are limited to 64 KiB
    chunk = data[i:i + 64 * 1024]
    s.sendall(b'DATA' + struct.pack('<I', len(chunk)) + chunk)
s.sendall(b'DONE' + struct.pack('<I', 0x5f164c36))  # mtime
print(s.recv(8))
s.sendall(b'QUIT' + b'\0' * 4)
