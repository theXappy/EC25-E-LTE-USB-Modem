"""Crash the modem DSP by sending the DIAG "error fatal" command, so the kernel produces an SSR ramdump.

This triggers a subsystem restart of the modem (the Hexagon DSP), which the MDM9607 recovers from on its own
in ~12 s. Pair it with a reader on /dev/ramdump_modem (see Extracting_the_Stored_K_ASME.md). Self-contained:
it frames the DIAG packet itself (HDLC + FCS-16), so it needs only pyserial.

usage: diag_crash.py COMx        (COMx = the modem's DM / diagnostic port)
"""
import sys
import time
import struct
import serial


def fcs16(data: bytes) -> int:
    """RFC 1662 / X.25 FCS-16, as DIAG uses it."""
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc ^ 0xFFFF


def diag_frame(payload: bytes) -> bytes:
    """Append the FCS, HDLC-escape, and terminate with 0x7E."""
    body = payload + struct.pack('<H', fcs16(payload))
    out = bytearray()
    for b in body:
        if b in (0x7E, 0x7D):
            out += bytes([0x7D, b ^ 0x20])
        else:
            out.append(b)
    out.append(0x7E)
    return bytes(out)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    port = sys.argv[1]
    s = serial.Serial(port, 115200, timeout=0.3)
    # Quiet the log stream first so the reply isn't buried (DIAG_LOG_CONFIG: disable).
    s.write(diag_frame(struct.pack('<LL', 0x73, 0)))
    time.sleep(0.5)
    s.reset_input_buffer()
    # DIAG_SUBSYS (0x4B), subsys 0x25 (DEBUG), cmd 0x0003 = "err fatal".
    pkt = bytes([0x4B, 0x25, 0x03, 0x00])
    print('sending', pkt.hex())
    s.write(diag_frame(pkt))
    buf, t = b'', time.time()
    while time.time() - t < 3:
        try:
            d = s.read(4096)
        except Exception as e:
            print('port error (expected once the modem goes down):', e)
            break
        if d:
            buf += d
    print('reply:', buf[:64].hex() if buf else '(none)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
