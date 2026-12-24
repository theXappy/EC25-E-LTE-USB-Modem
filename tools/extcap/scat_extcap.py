#!/usr/bin/env python3
"""Wireshark extcap: live Qualcomm DIAG capture through SCAT (https://github.com/fgsect/scat).

Shows up in Wireshark as the "Qualcomm DIAG (SCAT)" interface. It reads the modem's DM port with SCAT's
Qualcomm parser and writes the decoded GSMTAP / framed L2 / IP packets straight into Wireshark's pipe.
A toolbar (View > Interface Toolbars) re-attaches the modem, turns the radio off or on, forces a fresh
AKA, sends any AT command, and shows SCAT's console output.

Force AKA: this network (Pelephone 425-03) re-uses the stored EPS security context on ordinary
connections, so a capture can contain no authentication and no CK/IK. The modem does not expose the
stored K_ASME over DIAG (its EFS /nvm and /safe are firmware-blocked, and K_ASME is never logged). To
guarantee a derivable key, "Force AKA" (button, or the --force-aka option at capture start) makes the
network authenticate: AT+CFUN=0/1, then lock to WCDMA and back (nwscanmode 2 then 0). The IMSI detach
forces a 3G IMSI attach that this network authenticates (MM+GMM AKA), and the return to LTE then runs a
fresh EPS AKA. lte_keys.lua derives all keys from the SIM's CK/IK in that AKA, no key store needed.

NV keys (the better way, no AKA needed): Quectel's AT+QNVFR reads modem EFS files that DIAG blocks.
The stored EPS security context is the 44-byte item /nvm/alpha/modem/nas/lte_nas_emm_eps_native_context:
K_ASME (32) | UL NAS COUNT (u32 LE) | DL NAS COUNT (u32 LE) | eKSI | flags | EIA | EEA.
At each capture (re)start, and after Force AKA or the "NV keys" button, the extcap reads it and writes
it into the capture as a GSMTAP log packet "modem NV EPS context: kasme=... eksi= ul= dl= int= enc=".
lte_keys.lua picks that up, so a capture without any AKA still verifies and deciphers. The packet
holds the secret K_ASME: treat captures as sensitive. --no-nv-keys turns it off.

Packet layout (Ethernet/IPv4/UDP, like SCAT's own pcap writer):
  udp/4729   GSMTAP (RRC, NAS, MAC-LTE, events), decoded by Wireshark plus scat.lua for GSMTAPv3
  udp/47290  user-plane IP packets (scat.lua binds this port to IP)
  udp/47291  framed UMTS RLC / LTE RLC / LTE PDCP / LTE MAC ("umts-rlc", "pdcp-lte", ... magic),
             decoded by the rlc_udp / rlc_lte_udp / pdcp_lte_udp / mac_lte_udp heuristics.
             SCAT sends these to 47290 as well; they are moved here because scat.lua claims 47290 for IP.

SIM traffic: the modem's "UIM data" log (0x1098, dual-SIM 0x14CE) lists every character on the SIM I/O
line. SCAT enables it but doesn't parse it; this extcap rebuilds the T=0 APDUs and sends them as GSMTAP
type SIM (udp/4729), which Wireshark hands to its gsm_sim / iso7816.atr dissectors.
"""
import argparse
import datetime
import logging
import os
import queue
import struct
import sys
import threading
import time

EXTCAP_VERSION = '1.3.0'
NV_EPS_CTX = '/nvm/alpha/modem/nas/lte_nas_emm_eps_native_context'
IFACE = 'scat_qc'
PORT_CP, PORT_UP, PORT_L2 = 4729, 47290, 47291
L2_MAGICS = (b'umts-rlc', b'pdcp-lte', b'rlc-lte', b'mac-lte')
LAYERS = [
    ('ip', 'IP (user plane)', True),
    ('nas', 'NAS', True),
    ('rrc', 'RRC', True),
    ('pdcp', 'PDCP', True),
    ('rlc', 'RLC', True),
    ('mac', 'MAC', True),
    ('qmi', 'QMI', False),
]

# Toolbar controls
CTRL_REATTACH, CTRL_FORCE_AKA, CTRL_RADIO_OFF, CTRL_RADIO_ON, CTRL_AT, CTRL_LOG, CTRL_HELP, CTRL_NV_KEYS = range(8)
# Control pipe commands
CMD_INITIALIZED, CMD_SET, CMD_ADD, CMD_REMOVE, CMD_ENABLE, CMD_DISABLE, CMD_STATUSBAR, CMD_INFO, CMD_WARN, CMD_ERROR = range(10)


# ---------------------------------------------------------------- port discovery
def list_ports():
    from serial.tools import list_ports as lp
    return sorted(lp.comports(), key=lambda p: p.device)


def is_dm_port(p):
    d = (p.description or '').lower()
    return 'dm port' in d or 'diagnostic' in d


def is_at_port(p):
    return 'at port' in (p.description or '').lower()


def usb_serial(p):
    return getattr(p, 'serial_number', None) or ''


def find_dm_port():
    dms = [p for p in list_ports() if is_dm_port(p)]
    return dms[0].device if dms else None


def find_at_port(dm_device):
    ports = list_ports()
    dm = next((p for p in ports if p.device == dm_device), None)
    ats = [p for p in ports if is_at_port(p)]
    same = [p for p in ats if dm is not None and usb_serial(p) and usb_serial(p) == usb_serial(dm)]
    best = same or ats  # prefer the AT port of the same USB device as the DM port
    return best[0].device if best else None


# ---------------------------------------------------------------- extcap discovery output
def esc(s):
    return str(s).replace('{', '(').replace('}', ')')


def extcap_interfaces():
    print(f'extcap {{version={EXTCAP_VERSION}}}{{help=https://github.com/fgsect/scat}}')
    dm = find_dm_port()
    where = f'auto: {dm}' if dm else 'no DM port found'
    print(f'interface {{value={IFACE}}}{{display=Qualcomm DIAG (SCAT) [{where}]}}')
    print(f'control {{number={CTRL_REATTACH}}}{{type=button}}{{display=Re-attach}}'
          '{tooltip=AT+CFUN=0, wait 3 s, AT+CFUN=1: full detach and re-registration}')
    print(f'control {{number={CTRL_FORCE_AKA}}}{{type=button}}{{display=Force AKA}}'
          '{tooltip=Force the network to authenticate (CFUN cycle + WCDMA lock and back, ~95 s): '
          'puts a fresh EPS AKA with CK/IK in the capture so lte_keys.lua needs no key store}')
    print(f'control {{number={CTRL_NV_KEYS}}}{{type=button}}{{display=NV keys}}'
          '{tooltip=Read the stored EPS security context (K_ASME, eKSI, NAS COUNTs) from modem NV with '
          'AT+QNVFR and put it into the capture for lte_keys.lua}')
    print(f'control {{number={CTRL_RADIO_OFF}}}{{type=button}}{{display=Radio off}}{{tooltip=AT+CFUN=0}}')
    print(f'control {{number={CTRL_RADIO_ON}}}{{type=button}}{{display=Radio on}}{{tooltip=AT+CFUN=1}}')
    print(f'control {{number={CTRL_AT}}}{{type=string}}{{display=AT}}'
          '{tooltip=Type an AT command and press Enter; the reply goes to the status bar and the log}'
          '{validation=^[Aa][Tt].*$}')
    print(f'control {{number={CTRL_LOG}}}{{type=button}}{{role=logger}}{{display=Log}}'
          '{tooltip=SCAT console output and AT command replies}')
    print(f'control {{number={CTRL_HELP}}}{{type=button}}{{role=help}}{{display=Help}}'
          '{tooltip=SCAT on GitHub}')


def extcap_dlts():
    print('dlt {number=1}{name=EN10MB}{display=Ethernet (GSMTAP over UDP, from SCAT)}')


def extcap_config():
    ports = list_ports()
    dm, n = find_dm_port(), 0
    print(f'arg {{number={n}}}{{call=--dm-port}}{{display=DM (diagnostic) port}}{{type=selector}}'
          '{tooltip=Serial port of the modem\'s Qualcomm diagnostic interface}{group=Device}')
    print(f'value {{arg={n}}}{{value=auto}}{{display=Auto-detect ({esc(dm or "none found")})}}{{default=true}}')
    for p in ports:
        print(f'value {{arg={n}}}{{value={p.device}}}{{display={esc(p.description)}}}{{default=false}}')

    n += 1
    print(f'arg {{number={n}}}{{call=--at-port}}{{display=AT port (toolbar)}}{{type=selector}}'
          '{tooltip=Serial port used by the toolbar buttons and AT box}{group=Device}')
    at = find_at_port(dm) if dm else None
    print(f'value {{arg={n}}}{{value=auto}}{{display=Auto-detect ({esc(at or "none found")})}}{{default=true}}')
    for p in ports:
        print(f'value {{arg={n}}}{{value={p.device}}}{{display={esc(p.description)}}}{{default=false}}')

    n += 1
    print(f'arg {{number={n}}}{{call=--layers}}{{display=Layers}}{{type=multicheck}}'
          '{tooltip=Protocol layers SCAT asks the modem to log}{group=Capture}')
    for name, disp, on in LAYERS:
        print(f'value {{arg={n}}}{{value={name}}}{{display={disp}}}{{enabled=true}}{{default={str(on).lower()}}}')

    for flag, disp, tip in (
            ('--events', 'Qualcomm events', 'EMM/RRC state changes, timers, etc. (noisy)'),
            ('--msgs', 'Qualcomm debug messages', 'Extended message reports (very noisy)'),
            ('--gsmtapv3', 'GSMTAPv3 for 2G/3G/4G', 'Needs scat.lua; default is GSMTAPv2 except 5G NR'),
            ('--no-sim', 'Skip SIM APDUs',
             'By default the modem\'s SIM I/O log (0x1098) is decoded into GSMTAP SIM packets (ATR + APDUs)'),
            ('--force-aka', 'Force AKA at capture start',
             'About 10 s after capturing starts, run the Force AKA recipe once (~95 s) so a fresh EPS '
             'authentication with CK/IK is in the capture; lte_keys.lua then derives keys without a key store'),
            ('--no-nv-keys', 'Don\'t read NV keys',
             'By default the stored EPS context (K_ASME) is read from modem NV with AT+QNVFR at capture start '
             'and written into the capture, so lte_keys.lua works without AKA or key store')):
        n += 1
        print(f'arg {{number={n}}}{{call={flag}}}{{display={disp}}}{{type=boolflag}}{{default=false}}'
              f'{{tooltip={tip}}}{{group=Capture}}')

    n += 1
    print(f'arg {{number={n}}}{{call=--qmdl}}{{display=Also save raw QMDL to}}{{type=fileselect}}'
          '{mustexist=false}{tooltip=Optional: raw DIAG stream for re-parsing later with scat -d}{group=Capture}')


# ---------------------------------------------------------------- failures
class FifoClosed(Exception):
    """Wireshark closed the capture pipe: the capture is over."""


class DeviceLost(Exception):
    """The modem's DM port went away (unplugged, reset) or stopped answering."""


class PortBusy(Exception):
    """The DM port exists but another program has it open."""


# ---------------------------------------------------------------- pcap writer (SCAT writer interface)
class FifoPcapWriter:
    """SCAT writer that streams Ethernet/IPv4/UDP-wrapped packets into Wireshark's FIFO, flushing each one."""

    def __init__(self, fh):
        self.fh = fh
        self.ip_id = 0
        self.lock = threading.Lock()
        self.fh.write(struct.pack('<LHHlLLL', 0xa1b2c3d4, 2, 4, 0, 0, 0xffff, 1))
        self.fh.flush()

    def write_pkt(self, payload, port, radio_id=0, ts=None):
        if len(payload) > 65535 - 28:
            return
        ts = ts or datetime.datetime.now()
        dst = 0x7f000001 + max(radio_id, 0)
        ip = struct.pack('!BBHHHBBHLL', 0x45, 0, len(payload) + 28, self.ip_id, 0x4000, 64, 17, 0, 0x7f000001, dst)
        udp = struct.pack('!HHHH', 13337, port, len(payload) + 8, 0)
        frame = b'\x00' * 12 + b'\x08\x00' + ip + udp + payload
        rec = struct.pack('<LLLL', int(ts.timestamp()) & 0xffffffff, ts.microsecond, len(frame), len(frame))
        try:
            with self.lock:
                self.fh.write(rec + frame)
                self.fh.flush()
        except OSError as e:
            raise FifoClosed(str(e)) from e
        self.ip_id = (self.ip_id + 1) & 0xffff

    def marker(self, text):
        """Put a GSMTAP osmocore-log packet into the capture (shown as GSMTAP log, e.g. 'modem disconnected')."""
        from scat import util
        now = datetime.datetime.now()
        gsmtap = util.create_gsmtap_header(version=2, payload_type=util.gsmtap_type.OSMOCORE_LOG)
        log = util.create_osmocore_logging_header(
            timestamp=now, process_name='scat_extcap', pid=os.getpid(), level=5,
            subsys_name='extcap', filename='scat_extcap.py', line_number=0)
        self.write_cp(gsmtap + log + text.encode('utf-8'), 0, now)

    def write_cp(self, content, radio_id=0, ts=None):
        self.write_pkt(content, PORT_CP, radio_id, ts)

    def write_up(self, content, radio_id=0, ts=None):
        port = PORT_L2 if content.startswith(L2_MAGICS) else PORT_UP
        self.write_pkt(content, port, radio_id, ts)


# ---------------------------------------------------------------- SIM APDUs from DIAG log 0x1098 / 0x14CE
LOG_UIM_DATA = 0x1098     # "UIM data": every character on the SIM I/O line, tagged with its direction
LOG_UIM_DS_DATA = 0x14CE  # dual-SIM variant: each entry also carries a slot number
UIM_TX, UIM_RX, UIM_TS = 0x10, 0x80, 0x01
GSMTAP_TYPE_SIM = 0x04
GSMTAP_SIM_APDU, GSMTAP_SIM_ATR = 0x00, 0x01


class T0Assembler:
    """Rebuilds ISO 7816-3 T=0 exchanges from a direction-tagged character stream.

    The modem logs each character it sends to (TX) or receives from (RX) the card. Since the direction
    is known, framing is simple: a command header is 5 TX bytes; then the card answers with procedure
    bytes (ACK = INS, INS^FF, NULL 60) and data in either direction, until SW1 SW2.
    emit(kind, data, ts) gets 'atr', 'pps', 'apdu' (CLA INS P1 P2 P3 + data + SW1 SW2, procedure
    bytes stripped, the layout Wireshark's gsm_sim dissector expects) or 'junk'.
    """
    IDLE, ATR, PPS_REQ, PPS_RSP, HDR, PROC, XFER_ALL, XFER_ONE, SW2 = range(9)

    def __init__(self, emit):
        self.emit = emit
        self.state = self.IDLE
        self.buf = bytearray()
        self.ts = None

    def _junk(self, why):
        if self.buf:
            self.emit('junk', bytes(self.buf) + b' ' + why.encode(), self.ts)
        self.buf = bytearray()
        self.state = self.IDLE

    def _finish_idle_runs(self):
        """ATR and PPS have no end marker of their own: they end when the modem sends again."""
        if self.state == self.ATR:
            self.emit('atr', bytes(self.buf), self.ts)
        elif self.state == self.PPS_RSP:
            self.emit('pps', bytes(self.buf), self.ts)
        else:
            return
        self.buf = bytearray()
        self.state = self.IDLE

    def feed(self, direction, b, ts):
        st = self.state
        tx = direction == UIM_TX
        if st in (self.ATR, self.PPS_RSP) and tx:
            self._finish_idle_runs()
            st = self.state
        if st == self.IDLE:
            self.ts = ts
            if tx:
                self.buf = bytearray([b])
                self.state = self.PPS_REQ if b == 0xFF else self.HDR
            elif b in (0x3B, 0x3F):
                self.buf = bytearray([b])
                self.state = self.ATR
            else:
                self.buf = bytearray([b])  # e.g. the line dropping at SIM power-down
                self._junk('(unexpected byte from card)')
        elif st == self.ATR:
            self.buf.append(b)
        elif st == self.PPS_REQ:
            self.buf.append(b)
            if not tx:
                self.state = self.PPS_RSP
        elif st == self.PPS_RSP:
            self.buf.append(b)
        elif st == self.HDR:
            if not tx:
                self.buf.append(b)
                return self._junk('(card answered a short header)')
            self.buf.append(b)
            if len(self.buf) == 5:
                self.ins = self.buf[1]
                self.p3 = self.buf[4]
                self.n_tx = self.n_rx = 0
                self.state = self.PROC
        elif st == self.PROC:
            if tx:
                self._junk('(modem sent data without a procedure byte)')
                return self.feed(direction, b, ts)
            if b == 0x60:
                return  # NULL: card needs more time
            if b == self.ins:
                self.state = self.XFER_ALL
            elif b == self.ins ^ 0xFF:
                self.state = self.XFER_ONE
            elif b & 0xF0 in (0x60, 0x90):
                self.buf.append(b)
                self.state = self.SW2
            else:
                self.buf.append(b)
                self._junk('(bad procedure byte)')
        elif st in (self.XFER_ALL, self.XFER_ONE):
            if tx:
                self.buf.append(b)
                self.n_tx += 1
                if st == self.XFER_ONE or self.n_tx >= (self.p3 or 256):
                    self.state = self.PROC
            elif self.n_tx == 0 and self.n_rx < (self.p3 or 256):
                self.buf.append(b)
                self.n_rx += 1
                if st == self.XFER_ONE or self.n_rx >= (self.p3 or 256):
                    self.state = self.PROC
            else:
                self.state = self.PROC  # card stopped sending data: this is a procedure byte
                self.feed(direction, b, ts)
        elif st == self.SW2:
            if tx:
                self._junk('(no SW2)')
                return self.feed(direction, b, ts)
            self.buf.append(b)
            self.emit('apdu', bytes(self.buf), self.ts)
            self.buf = bytearray()
            self.state = self.IDLE


class UimLogDecoder:
    """SCAT log handler for 0x1098 / 0x14CE: turns them into GSMTAP SIM packets (one per APDU, plus ATRs)."""

    def __init__(self, log=None):
        self.log = log or (lambda s: None)
        self.out = []
        self.slots = {}
        self.stats = {'apdu': 0, 'atr': 0, 'pps': 0, 'junk': 0}

    def _assembler(self, slot):
        if slot not in self.slots:
            def emit(kind, data, ts, slot=slot):
                self.stats[kind] += 1
                if kind == 'apdu':
                    self.out.append((GSMTAP_SIM_APDU, slot, data, ts))
                elif kind == 'atr':
                    self.out.append((GSMTAP_SIM_ATR, slot, data, ts))
                elif kind == 'pps':
                    self.log(f'SIM slot {slot}: PPS {data.hex(" ")}')
                else:
                    self.log(f'SIM slot {slot}: unparsed bytes {data.hex(" ")}')
            self.slots[slot] = T0Assembler(emit)
        return self.slots[slot]

    def entries(self, body, dual):
        """Yields (direction, slot, byte) and ('ts', slot, raw_ts) from one log record body."""
        pos = 1  # body[0]: number of bytes that follow
        step = 3 if dual else 2
        while pos < len(body):
            tag = body[pos]
            slot = body[pos + 1] if dual else 0
            if tag in (UIM_TX, UIM_RX) and pos + step <= len(body):
                yield tag, slot, body[pos + step - 1]
                pos += step
            elif tag == UIM_TS and pos + step - 1 + 8 <= len(body):
                yield 'ts', slot, struct.unpack('<Q', body[pos + step - 1:pos + step + 7])[0]
                pos += step - 1 + 8
            else:
                self.log(f'UIM log: unknown entry type {tag:#04x}, rest of record skipped')
                break

    def handle(self, pkt_header, pkt_body, args=None):
        from scat import util
        dual = pkt_header.log_id == LOG_UIM_DS_DATA
        items = list(self.entries(pkt_body, dual))
        # A record ends with the time of its characters; records cut at 247 bytes have none.
        ts_raw = next((v for d, _, v in items if d == 'ts'), pkt_header.timestamp)
        ts = util.parse_qxdm_ts(ts_raw)
        for d, slot, v in items:
            if d != 'ts':
                self._assembler(slot).feed(d, v, ts)
        out, self.out = self.out, []
        if not out:
            return None
        cp = []
        for sub_type, slot, data, _ in out:
            hdr = util.create_gsmtap_header(version=2, payload_type=GSMTAP_TYPE_SIM, sub_type=sub_type,
                                            antenna_nr=slot)
            cp.append(hdr + data)
        return {'cp': cp, 'ts': out[0][3], 'radio_id': 0}


# ---------------------------------------------------------------- toolbar control channel
class Toolbar:
    def __init__(self, ctrl_in, ctrl_out, at_port, logfile):
        self.at_port = at_port
        self.logfile = logfile
        self.out = open(ctrl_out, 'wb') if ctrl_out else None
        self.out_lock = threading.Lock()
        self.jobs = queue.Queue()
        self.closed = threading.Event()  # set when Wireshark closes the control pipe (capture stopped)
        self._aka_lock = threading.Lock()  # only one Force AKA recipe at a time
        self.writer = None       # set by capture(): NV keys are written into the capture through it
        self.nv_enabled = False  # read NV keys at capture start / after Force AKA
        self._nv_last = None     # last AT+QNVFR reply, to notice when the stored context changes
        self._at_lock = threading.Lock()  # the AT port opens exclusively: one command at a time
        if ctrl_in:
            threading.Thread(target=self._reader, args=(ctrl_in,), daemon=True).start()
            threading.Thread(target=self._worker, daemon=True).start()

    def send(self, control, command, payload=b''):
        if isinstance(payload, str):
            payload = payload.encode('utf-8', 'replace')
        if not self.out:
            return
        msg = b'T' + struct.pack('>L', len(payload) + 2)[1:] + bytes([control, command]) + payload
        try:
            with self.out_lock:
                self.out.write(msg)
                self.out.flush()
        except OSError:
            self.out = None

    def log(self, text):
        line = f'{datetime.datetime.now():%H:%M:%S} {text.rstrip()}\n'
        if self.logfile:
            self.logfile.write(line)
            self.logfile.flush()
        self.send(CTRL_LOG, CMD_ADD, line)

    def status(self, text):
        self.send(CTRL_LOG, CMD_STATUSBAR, text)

    def _reader(self, path):
        with open(path, 'rb') as fh:
            while True:
                hdr = fh.read(6)
                if len(hdr) < 6 or hdr[0:1] != b'T':
                    self.closed.set()  # Wireshark closed the pipe
                    return
                length = int.from_bytes(hdr[1:4], 'big')
                control, command = hdr[4], hdr[5]
                payload = fh.read(length - 2) if length > 2 else b''
                if command == CMD_SET:
                    self.jobs.put((control, payload.decode('utf-8', 'replace')))

    def _worker(self):
        while True:
            control, value = self.jobs.get()
            try:
                if control == CTRL_REATTACH:
                    self.at('AT+CFUN=0')
                    time.sleep(3)
                    self.at('AT+CFUN=1')
                elif control == CTRL_FORCE_AKA:
                    self.force_aka()
                elif control == CTRL_NV_KEYS:
                    self.nv_keys('button')
                elif control == CTRL_RADIO_OFF:
                    self.at('AT+CFUN=0')
                elif control == CTRL_RADIO_ON:
                    self.at('AT+CFUN=1')
                elif control == CTRL_AT and value.strip():
                    self.at(value.strip())
            except Exception as e:  # keep the toolbar alive whatever happens
                self.log(f'toolbar error: {e}')
                self.send(CTRL_LOG, CMD_WARN, str(e))

    def force_aka(self, auto=False):
        """Make the network run a fresh AKA, so the capture has CK/IK to derive K_ASME from.
        Recipe (verified on Pelephone 425-03): CFUN=0/1, then lock to WCDMA and back. The IMSI detach
        at CFUN=0 turns the next 3G registration into an IMSI attach, which the network authenticates
        (MM+GMM AKA); returning to LTE then triggers a fresh EPS AKA. A CFUN cycle alone does not."""
        if not self._aka_lock.acquire(blocking=False):
            self.log('Force AKA: already running, ignoring')
            return
        tag = 'Force AKA (auto)' if auto else 'Force AKA'
        try:
            self.status(f'{tag}: detaching (AT+CFUN=0)...')
            self.log(f'{tag}: starting (~95 s); keep capturing')
            self.at('AT+CFUN=0')
            time.sleep(3)
            self.status(f'{tag}: re-attaching, waiting ~20 s for LTE...')
            self.at('AT+CFUN=1')
            time.sleep(20)
            self.status(f'{tag}: locking to WCDMA for a 3G IMSI attach (MM/GMM AKA), ~40 s...')
            self.at('AT+QCFG="nwscanmode",2,1')
            time.sleep(40)
            self.status(f'{tag}: back to automatic, waiting ~30 s for the EPS AKA...')
            self.at('AT+QCFG="nwscanmode",0,1')
            time.sleep(30)
            self.status(f'{tag}: done - a fresh AKA (UMTS + EPS) should be in the capture')
            self.log(f'{tag}: done')
            if self.nv_enabled:
                time.sleep(5)
                self.nv_keys('after Force AKA')
        except Exception as e:
            self.log(f'{tag}: error: {e}')
            self.status(f'{tag}: error: {e}')
        finally:
            self._aka_lock.release()

    def nv_poller(self):
        """The modem writes its live EPS context back to NV only now and then (e.g. at detach), so a fresh
        AKA shows up in NV later. Poll and add a new marker whenever the stored context changes."""
        while not self.closed.wait(NV_POLL_S):
            try:
                self.nv_keys('changed in NV', only_changed=True)
            except Exception as e:
                self.log(f'NV keys poll: {e}')

    def nv_keys(self, why, only_changed=False):
        """Read the stored EPS security context from modem NV (AT+QNVFR) and write it into the capture.
        The reply holds K_ASME: it goes only into the capture, never into the toolbar log or log file."""
        if not self.writer:
            return
        try:
            reply = self.at(f'AT+QNVFR="{NV_EPS_CTX}"', quiet=True)
        except Exception as e:
            if not only_changed:
                self.log(f'NV keys ({why}): {e}')
            return
        if only_changed and reply == self._nv_last:
            return
        self._nv_last = reply
        import re
        m = re.search(r'\+QNVFR:\s*([0-9A-Fa-f]+)', reply)
        data = bytes.fromhex(m.group(1)) if m and len(m.group(1)) % 2 == 0 else b''
        if len(data) < 44:
            err = 'no reply' if not reply else ('unexpected length %d' % len(data) if m else reply[-60:])
            self.log(f'NV keys ({why}): could not read {NV_EPS_CTX} ({err})')
            self.status('NV keys: not available on this modem')
            return
        kasme = data[:32]
        ul, dl = struct.unpack('<LL', data[32:40])
        eksi, flags, eia, eea = data[40], data[41], data[42], data[43]
        if not any(kasme):
            self.log(f'NV keys ({why}): no stored EPS context (K_ASME is all zero)')
            return
        self.writer.marker(f'modem NV EPS context: kasme={kasme.hex()} eksi={eksi} ul={ul} dl={dl} '
                           f'int={eia} enc={eea} flags=0x{flags:02x} source=AT+QNVFR')
        # log without the key; a short fingerprint lets you tell contexts apart
        import hashlib
        fp = hashlib.sha256(kasme).hexdigest()[:8]
        self.log(f'NV keys ({why}): stored EPS context put in the capture: eKSI {eksi}, NAS COUNT UL {ul} DL {dl}, '
                 f'EIA{eia}/EEA{eea}, K_ASME fingerprint {fp}')
        self.status(f'NV keys: EPS context (eKSI {eksi}, UL {ul}, DL {dl}) written into the capture')

    def at(self, cmd, quiet=False):
        import serial
        if not self.at_port:
            raise RuntimeError('No AT port found; pick one in the interface options')
        with self._at_lock, serial.Serial(self.at_port, 115200, timeout=0.3) as s:
            s.reset_input_buffer()
            s.write((cmd + '\r').encode())
            reply, deadline = b'', time.time() + 5
            while time.time() < deadline:
                reply += s.read(4096)
                if any(t in reply for t in (b'\r\nOK\r\n', b'ERROR')):
                    break
        text = ' | '.join(l.strip() for l in reply.decode(errors='replace').splitlines() if l.strip())
        if quiet:
            return text
        self.log(f'{self.at_port} > {cmd}  <  {text or "(no reply)"}')
        self.status(f'{cmd}: {text or "(no reply)"}')
        return text


class LineSink:
    """File-like object that routes SCAT's stdout and logging lines to the toolbar log."""

    def __init__(self, toolbar):
        self.toolbar, self.buf = toolbar, ''
        self.last, self.repeats = None, 0

    def write(self, s):
        self.buf += s
        while '\n' in self.buf:
            line, self.buf = self.buf.split('\n', 1)
            if not line.strip():
                continue
            if line == self.last:  # collapse floods such as SCAT's per-packet warnings
                self.repeats += 1
                if self.repeats % 100 == 0:
                    self.toolbar.log(f'(previous line repeated {self.repeats} times so far)')
                continue
            if self.repeats:
                self.toolbar.log(f'(previous line repeated {self.repeats} times)')
            self.last, self.repeats = line, 0
            self.toolbar.log(line)
        return len(s)

    def flush(self):
        pass


# ---------------------------------------------------------------- capture
def capture(args):
    import scat.iodevices
    import scat.writers
    from scat.parsers.qualcomm.qualcommparser import QualcommParser

    dm_port = find_dm_port() if args.dm_port in (None, '', 'auto') else args.dm_port
    if args.at_port in (None, '', 'auto'):
        at_port = find_at_port(dm_port) if dm_port else None
    else:
        at_port = args.at_port

    layers = []
    for item in args.layers or []:
        layers += [l for l in item.split(',') if l]
    layers = layers or [n for n, _, on in LAYERS if on]

    log_dir = os.path.join(os.environ.get('TEMP', '.'), 'scat_extcap')
    os.makedirs(log_dir, exist_ok=True)
    logfile = open(os.path.join(log_dir, 'last_capture.log'), 'w', encoding='utf-8')

    fifo = open(args.fifo, 'wb')
    writer = FifoPcapWriter(fifo)
    toolbar = Toolbar(args.extcap_control_in, args.extcap_control_out, at_port, logfile)
    toolbar.writer, toolbar.nv_enabled = writer, not args.no_nv_keys

    sink = LineSink(toolbar)
    sys.stdout = sink  # SCAT prints parsed info lines with print()
    logger = logging.getLogger('scat')
    logger.handlers[:] = [logging.StreamHandler(sink)]
    logger.handlers[0].setFormatter(logging.Formatter('%(levelname)s %(name)s: %(message)s'))
    logger.setLevel(logging.INFO)

    toolbar.log(f'DM port {dm_port or "(waiting)"}, AT port {at_port or "none"}, layers {",".join(layers)}')

    parser = QualcommParser()
    parser.set_writer([writer])
    parser.set_parameter({
        'log_level': logging.INFO, 'qsr-hash': None, 'qsr4-hash': None,
        'events': args.events, 'msgs': args.msgs, 'cacombos': False, 'combine-stdout': False,
        'disable-crc-check': False, 'layer': layers, 'format': 'x', 'gsmtapv3': args.gsmtapv3})
    if not args.no_sim:
        # SCAT enables log 0x1098 but has no parser for it: decode the SIM traffic here.
        uim = UimLogDecoder(toolbar.log)
        parser.process[LOG_UIM_DATA] = uim.handle
        parser.process[LOG_UIM_DS_DATA] = uim.handle
    raw = scat.writers.RawWriter(args.qmdl) if args.qmdl else None

    io_device, sessions = None, 0
    try:
        while not toolbar.closed.is_set():
            # 1. Wait for the DM port (first start with the modem unplugged, or after a disconnect).
            try:
                dm_port, io_device = wait_for_dm_port(args, toolbar, fail_if_busy=(sessions == 0))
            except PortBusy as e:
                sys.stderr.write(f'{e}\n')
                return 1
            if io_device is None:
                break  # capture stopped while waiting
            if args.at_port in (None, '', 'auto'):
                toolbar.at_port = find_at_port(dm_port)
            parser.set_io_device(io_device)

            # 2. (Re)initialize DIAG and stream until the modem disappears or Wireshark stops.
            try:
                if sessions:
                    writer.marker(f'scat_extcap: modem reconnected on {dm_port}, re-initializing diag')
                    time.sleep(REINIT_SETTLE_S)  # let the freshly enumerated modem finish booting
                toolbar.status(f'SCAT: initializing diag on {dm_port} (about 20 s)...')
                parser.log_id_range = {}
                parser.stop_diag()
                parser.init_diag()
                if not parser.log_id_range:
                    raise DeviceLost('the modem did not answer DIAG requests (still booting?)')
                parser.prepare_diag()
                sessions += 1
                toolbar.log(f'capturing from {dm_port} (session {sessions})')
                toolbar.status(f'SCAT: capturing from {dm_port}')
                if toolbar.nv_enabled:  # every session: the context may have changed while unplugged
                    threading.Thread(target=toolbar.nv_keys, args=(f'session {sessions} start',),
                                     daemon=True).start()
                    if sessions == 1:
                        threading.Thread(target=toolbar.nv_poller, daemon=True).start()
                if args.force_aka and sessions == 1 and not getattr(toolbar, '_aka_started', False):
                    toolbar._aka_started = True  # once per capture, not after a reconnect
                    threading.Thread(target=lambda: (time.sleep(10), toolbar.force_aka(auto=True)),
                                     daemon=True).start()
                parser.run_diag(raw)
                break  # run_diag only returns on KeyboardInterrupt
            except DeviceLost as e:
                io_device.close()
                io_device = None
                toolbar.log(f'modem lost on {dm_port}: {e}')
                toolbar.status(f'SCAT: modem disconnected from {dm_port}, waiting for it to come back...')
                writer.marker(f'scat_extcap: modem disconnected from {dm_port} ({e})')
                time.sleep(1)
    except FifoClosed as e:
        toolbar.log(f'capture ended: Wireshark closed the pipe ({e})')
    finally:
        if io_device is not None:
            try:
                parser.stop_diag()
            except Exception:
                pass
    return 0


NV_POLL_S = 20           # how often the stored EPS context in modem NV is checked for changes
REINIT_SETTLE_S = 3      # pause after the port reappears before talking DIAG to the modem
PRESENCE_CHECK_S = 2.0    # while reads come back empty, check this often that the port still exists


def open_dm_io(port):
    """scat SerialIO that raises DeviceLost when the port errors out or vanishes from the system."""
    import serial
    import scat.iodevices

    class WatchedSerialIO(scat.iodevices.SerialIO):
        def __init__(self, port_name):
            super().__init__(port_name, 115200, True, True)
            self.port_name, self.last_check = port_name, time.monotonic()

        def read(self, read_size, decode_hdlc=False):
            try:
                buf = super().read(read_size, decode_hdlc)
            except serial.SerialException as e:
                raise DeviceLost(str(e)) from e
            if not buf and time.monotonic() - self.last_check > PRESENCE_CHECK_S:
                self.last_check = time.monotonic()
                if self.port_name not in {p.device for p in list_ports()}:
                    raise DeviceLost(f'{self.port_name} disappeared')
            return buf

        def write(self, write_buf, encode_hdlc=False):
            try:
                super().write(write_buf, encode_hdlc)
            except serial.SerialException as e:
                raise DeviceLost(str(e)) from e

        def close(self):
            try:
                self.port.close()
            except Exception:
                pass

    return WatchedSerialIO(port)


def wait_for_dm_port(args, toolbar, fail_if_busy):
    """Return (port, io) once the DM port exists and opens; (None, None) if the capture is stopped meanwhile."""
    import serial
    auto = args.dm_port in (None, '', 'auto')
    announced = False
    while not toolbar.closed.is_set():
        port = find_dm_port() if auto else (args.dm_port if args.dm_port in {p.device for p in list_ports()} else None)
        if port:
            try:
                return port, open_dm_io(port)
            except serial.SerialException as e:
                busy = 'in use' in str(e).lower() or 'access is denied' in str(e).lower()
                if busy and fail_if_busy:
                    raise PortBusy(f'Cannot open DM port {port}: it is in use by another program '
                                   '(another SCAT or capture, QWinLog, QXDM...). Close it and retry.') from e
                # Right after re-plugging the port can exist but refuse to open for a moment: keep trying.
        if not announced:
            what = 'a Qualcomm DM port' if auto else args.dm_port
            toolbar.log(f'waiting for {what} to appear...')
            toolbar.status(f'SCAT: waiting for {what} (plug the modem in)...')
            announced = True
        time.sleep(1)
    return None, None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--extcap-interfaces', action='store_true')
    ap.add_argument('--extcap-interface')
    ap.add_argument('--extcap-dlts', action='store_true')
    ap.add_argument('--extcap-config', action='store_true')
    ap.add_argument('--extcap-version')
    ap.add_argument('--extcap-capture-filter')
    ap.add_argument('--extcap-control-in')
    ap.add_argument('--extcap-control-out')
    ap.add_argument('--capture', action='store_true')
    ap.add_argument('--fifo')
    ap.add_argument('--dm-port', default='auto')
    ap.add_argument('--at-port', default='auto')
    ap.add_argument('--layers', action='append')
    ap.add_argument('--events', action='store_true')
    ap.add_argument('--msgs', action='store_true')
    ap.add_argument('--gsmtapv3', action='store_true')
    ap.add_argument('--no-sim', action='store_true')
    ap.add_argument('--force-aka', action='store_true')
    ap.add_argument('--no-nv-keys', action='store_true')
    ap.add_argument('--qmdl')
    args, _unknown = ap.parse_known_args()

    if args.extcap_interfaces:
        extcap_interfaces()
    elif args.extcap_dlts:
        extcap_dlts()
    elif args.extcap_config:
        extcap_config()
    elif args.capture:
        if not args.fifo:
            sys.stderr.write('--fifo is required\n')
            return 1
        return capture(args)
    else:
        ap.print_help()
    return 0


if __name__ == '__main__':
    sys.exit(main())
