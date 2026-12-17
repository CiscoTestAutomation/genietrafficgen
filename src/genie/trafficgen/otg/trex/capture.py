"""Translate OTG capture settings to per-port TRex BPF captures."""

import logging
import struct
import time
from dataclasses import dataclass

from genie.harness.exceptions import GenieTgnError

from .packet import HEADERS

log = logging.getLogger(__name__)

FRAME_LIMIT = 1000
FILTER_FIELDS = {
    'ethernet': {field: position for field, position in HEADERS['ethernet'][1].items()},
    'vlan': {'id': (116, 12), 'priority': (112, 3), 'cfi': (115, 1), 'protocol': (128, 16)},
    'ipv4': {**HEADERS['ipv4'][1], 'header_checksum': (80, 16)},
    'ipv6': HEADERS['ipv6'][1],
}
FILTER_ORDER = {'ethernet': 0, 'vlan': 1, 'ipv4': 2, 'ipv6': 2}


def _filter_field(protocol, field, match):
    locations = FILTER_FIELDS[protocol]
    if field not in locations:
        raise GenieTgnError('Unsupported TRex capture filter field: {}.{}'.format(protocol, field))
    offset, width = locations[field]
    value = int(match['value'], 16)
    full_mask = (1 << width) - 1
    mask = int(match.get('mask') or '0', 16) or full_mask
    if value > full_mask or mask > full_mask:
        raise GenieTgnError('TRex capture filter exceeds the {}-bit {} field'.format(width, field))
    # BPF's longest load is four bytes. Compare wide addresses a word at a time.
    cursor, shift = divmod(offset, 8)
    byte_count = (shift + width + 7) // 8
    remaining = byte_count
    trailing = byte_count * 8 - shift - width
    base = {'ethernet': 'ether', 'vlan': 'ether', 'ipv4': 'ip', 'ipv6': 'ip6'}[protocol]
    checks = []
    while remaining:
        span = next(size for size in (4, 2, 1) if size <= remaining)
        remaining -= span
        part_mask = (1 << (span * 8)) - 1
        mask_part = (mask << trailing >> (remaining * 8)) & part_mask
        value_part = (value << trailing >> (remaining * 8)) & mask_part
        if mask_part:
            field_read = '{}[{}:{}]'.format(base, cursor, span)
            # libpcap can miscompile a comparison with a full 32-bit mask and zero.
            if mask_part != part_mask:
                field_read += ' & {:#x}'.format(mask_part)
            checks.append('({} = {:#x})'.format(field_read, value_part))
        cursor += span
    expr = '(' + ' and '.join(checks) + ')'
    return 'not ' + expr if match.get('negate') else expr


def _bpf(filters):
    groups = {protocol: [] for protocol in FILTER_FIELDS}
    for entry in filters:
        protocol = entry['choice']
        if protocol not in groups:
            raise GenieTgnError('Unsupported TRex capture filter: {}'.format(protocol))
        groups[protocol].extend(_filter_field(protocol, field, match)
                                for field, match in entry[protocol].items())
    terms = []
    for protocol in sorted(groups, key=FILTER_ORDER.get):
        if groups[protocol]:
            if protocol in ('ipv4', 'ipv6'):
                terms.append('ip' if protocol == 'ipv4' else 'ip6')
            terms.extend(groups[protocol])
            if protocol == 'vlan':
                # Place the VLAN primitive after absolute Ethernet fields and
                # before any IP fields so libpcap applies the correct offsets.
                terms.append('vlan')
    return ' and '.join(terms)


@dataclass(frozen=True)
class CaptureOptions:
    bpf: str = ''
    snaplen: int = 0
    overwrite: bool = True


def capture_options(entries, ports):
    """Validate the configured filters and associate each capture with its ports."""
    configured = {}
    for entry in entries:
        if entry.get('format', 'pcap') != 'pcap' or int(entry.get('max_file_size', 0)):
            raise GenieTgnError('TRex capture uses PCAP and a fixed packet limit')
        options = CaptureOptions(_bpf(entry.get('filters', [])), entry.get('packet_size', 0),
                                 entry.get('overwrite', True))
        for name in entry.get('port_names') or ports:
            if name not in ports or name in configured:
                raise GenieTgnError('Invalid or duplicate TRex capture port: {}'.format(name))
            configured[name] = options
    return configured


class Captures:
    """Own only the capture IDs started by the current OTG connection."""

    def __init__(self, client):
        self.client = client
        self.options = {}
        self.active = {}
        self.records = {}
        self.started = {}

    def start(self, name, port):
        if name in self.active:
            log.info('TRex capture already active: port=%s STL port=%s capture_id=%s',
                     name, port, self.active[name])
            return
        options = self.options.get(name, CaptureOptions())
        capture = self.client.start_capture(
            rx_ports=[port], tx_ports=[port], limit=FRAME_LIMIT,
            mode='cyclic' if options.overwrite else 'fixed',
            bpf_filter=options.bpf, snaplen=options.snaplen,
        )
        self.active[name] = capture['id']
        self.records[name] = []
        self.started[name] = time.time()
        log.info(
            'TRex capture started: port=%s STL port=%s capture_id=%s direction=RX+TX '
            'mode=%s packet_limit=%d snapshot_bytes=%s bpf_filter=%s',
            name, port, capture['id'], 'cyclic' if options.overwrite else 'fixed', FRAME_LIMIT,
            options.snaplen or 'full', options.bpf or 'none')

    def stop(self, name):
        if name in self.active:
            pending = []
            self.client.stop_capture(self.active[name], output=pending)
            del self.active[name]
            self._remember(name, pending)

    def close(self):
        for name in list(self.active):
            self.stop(name)

    def _remember(self, name, pending):
        options = self.options.get(name, CaptureOptions())
        frames = self.records[name] + pending
        self.records[name] = frames[-FRAME_LIMIT:] if options.overwrite else frames[:FRAME_LIMIT]

    def read(self, name, packet_slice):
        if name in self.active:
            pending = []
            self.client.fetch_capture_packets(self.active[name], pending, pkt_count=FRAME_LIMIT)
            self._remember(name, pending)
        frames = self.records.get(name, [])
        if packet_slice is not None:
            frames = frames[packet_slice]
        snaplen = self.options.get(name, CaptureOptions()).snaplen or 65535
        output = bytearray(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, snaplen, 1))
        for frame in frames:
            timestamp = int((self.started[name] + frame['ts']) * 1000000)
            seconds, usec = divmod(timestamp, 1000000)
            original = frame['binary']
            data = original[:snaplen]
            output.extend(struct.pack('<IIII', seconds, usec, len(data), frame.get('wirelen', len(original))))
            output.extend(data)
        return bytes(output)
