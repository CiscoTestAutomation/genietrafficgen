"""Build Ethernet packets and TRex Field Engine programs from OTG flows."""

import ipaddress
import struct
from dataclasses import dataclass
from math import isfinite

from genie.harness.exceptions import GenieTgnError

# Bit offsets are relative to the start of the protocol header.
HEADERS = {
    'ethernet': ('Ether', {'dst': (0, 48), 'src': (48, 48), 'ether_type': (96, 16)}),
    'vlan': ('Dot1Q', {'priority': (0, 3), 'cfi': (3, 1), 'id': (4, 12), 'tpid': (-16, 16)}),
    'ipv4': ('IP', {
        'version': (0, 4), 'header_length': (4, 4), 'priority': (8, 8),
        'total_length': (16, 16), 'identification': (32, 16), 'reserved': (48, 1),
        'dont_fragment': (49, 1), 'more_fragments': (50, 1), 'fragment_offset': (51, 13),
        'time_to_live': (64, 8), 'protocol': (72, 8), 'src': (96, 32), 'dst': (128, 32),
    }),
    'ipv6': ('IPv6', {
        'version': (0, 4), 'traffic_class': (4, 8), 'flow_label': (12, 20),
        'payload_length': (32, 16), 'next_header': (48, 8), 'hop_limit': (56, 8),
        'src': (64, 128), 'dst': (192, 128),
    }),
    'udp': ('UDP', {'src_port': (0, 16), 'dst_port': (16, 16), 'length': (32, 16)}),
    'tcp': ('TCP', {
        'src_port': (0, 16), 'dst_port': (16, 16), 'seq_num': (32, 32), 'ack_num': (64, 32),
        'data_offset': (96, 4), 'ecn_ns': (103, 1), 'ecn_cwr': (104, 1),
        'ecn_echo': (105, 1), 'ctl_urg': (106, 1), 'ctl_ack': (107, 1),
        'ctl_psh': (108, 1), 'ctl_rst': (109, 1), 'ctl_syn': (110, 1),
        'ctl_fin': (111, 1), 'window': (112, 16),
    }),
    'vxlan': ('VXLAN', {'flags': (0, 8), 'reserved0': (8, 24), 'vni': (32, 24), 'reserved1': (56, 8)}),
    'gre': ('GRE', {
        'checksum_present': (0, 1), 'reserved0': (1, 12), 'version': (13, 3),
        'protocol': (16, 16), 'reserved1': (48, 16),
    }),
    'arp': ('ARP', {
        'hardware_type': (0, 16), 'protocol_type': (16, 16), 'hardware_length': (32, 8),
        'protocol_length': (40, 8), 'operation': (48, 16),
        'sender_hardware_addr': (64, 48), 'sender_protocol_addr': (112, 32),
        'target_hardware_addr': (144, 48), 'target_protocol_addr': (192, 32),
    }),
    'icmp': ('ICMP', {'type': (0, 8), 'code': (8, 8), 'identifier': (32, 16),
                      'sequence_number': (48, 16)}),
    'icmpv6': ('ICMPv6EchoRequest', {'type': (0, 8), 'code': (8, 8), 'identifier': (32, 16),
                                   'sequence_number': (48, 16)}),
}
RATE_UNITS = {'pps': ('pps', 1), 'bps': ('bps_L2', 1), 'kbps': ('bps_L2', 1000),
              'mbps': ('bps_L2', 1000000), 'gbps': ('bps_L2', 1000000000),
              'percentage': ('percentage', 1)}
TEMPLATE_ADDRESSES = {
    'ethernet': {'src': '00:00:00:00:00:00', 'dst': '00:00:00:00:00:00'},
    'ipv4': {'src': '0.0.0.0', 'dst': '0.0.0.0'},
    'ipv6': {'src': '::', 'dst': '::'},
    'arp': {'hwsrc': '00:00:00:00:00:00', 'hwdst': '00:00:00:00:00:00',
            'psrc': '0.0.0.0', 'pdst': '0.0.0.0'},
}


def _number(value):
    if isinstance(value, str):
        if value.count(':') == 5 and all(len(part) == 2 for part in value.split(':')):
            return int(value.replace(':', ''), 16)
        if ':' in value or '.' in value:
            return int(ipaddress.ip_address(value))
        if value.lower().startswith('0x'):
            return int(value, 16)
    return int(value)


@dataclass(frozen=True)
class Pattern:
    """A fixed field, value list, or inclusive arithmetic sequence."""

    start: int
    end: int
    step: int = 1
    values: tuple = ()

    @classmethod
    def read(cls, setting, width):
        choice = setting['choice']
        if choice == 'value':
            start = end = _number(setting['value'])
            pattern = cls(start, end)
        elif choice == 'values':
            values = tuple(map(_number, setting['values']))
            if not values:
                raise GenieTgnError('A TRex field value list cannot be empty')
            pattern = cls(values[0], values[-1], values=values)
        elif choice in ('increment', 'decrement'):
            counter = setting[choice]
            start = _number(counter['start'])
            step = _number(counter.get('step', 1)) * (1 if choice == 'increment' else -1)
            count = int(counter.get('count', 1))
            if count < 1 or step == 0:
                raise GenieTgnError('TRex counters require a positive count and a nonzero step')
            pattern = cls(start, start + (count - 1) * step, step)
        else:
            raise GenieTgnError('Unsupported TRex packet field pattern: {}'.format(choice))
        bounds = pattern.values or (pattern.start,)
        if min(bounds) < 0 or max(bounds) >= 1 << width:
            raise GenieTgnError('A TRex field pattern exceeds its {}-bit field'.format(width))
        if not 0 <= pattern.end < 1 << width:
            if width >= 64 or abs(step) * count > 1 << width:
                raise GenieTgnError('A TRex field pattern exceeds its {}-bit field'.format(width))
            if width == 48:
                if count > 65535:
                    raise GenieTgnError('TRex MAC counters crossing the field boundary support up to 65535 values')
                values = tuple((start + step * index) % (1 << width) for index in range(count))
                return cls(values[0], values[-1], values=values)
        return pattern

    @property
    def variable(self):
        return self.start != self.end or len(self.values) > 1

    def flow_var(self, stl, name, width):
        size = next(size for size in (1, 2, 4, 8) if size * 8 >= width)
        if self.values:
            return stl.STLVmFlowVar(name=name, size=size, value_list=list(self.values))
        minimum, maximum = sorted((self.start, self.end))
        # TRex wraps modulo the inclusive range, not at the last step.
        # Pad the unused end so a wrap lands on the OTG start value.
        if self.step > 0:
            maximum += self.step - 1
        else:
            minimum += self.step + 1
        if minimum < 0 or maximum >= 1 << (size * 8):
            count = abs(self.end - self.start) // abs(self.step) + 1
            if count > 65535:
                raise GenieTgnError('TRex field range cannot wrap within its variable width')
            stop = self.end + (1 if self.step > 0 else -1)
            return stl.STLVmFlowVar(name=name, size=size,
                                    value_list=list(range(self.start, stop, self.step)))
        return stl.STLVmFlowVar(
            name=name, size=size, min_value=minimum,
            max_value=maximum, init_value=self.start,
            step=abs(self.step), op='inc' if self.step > 0 else 'dec',
        )


def _placement(offset, width):
    first, bit = divmod(offset, 8)
    size = (bit + width + 7) // 8
    return first, size, size * 8 - bit - width


def _write_bits(packet, offset, width, value):
    first, size, shift = _placement(offset, width)
    mask = ((1 << width) - 1) << shift
    current = int.from_bytes(packet[first:first + size], 'big')
    packet[first:first + size] = ((current & ~mask) | (value << shift)).to_bytes(size, 'big')


def _field_vm(stl, packet, offset, width, pattern):
    """Write a variable without disturbing the bits adjacent to its field."""
    name = 'field_{}'.format(offset)
    first, size, shift = _placement(offset, width)
    if width == 128:
        low_mask = (1 << 64) - 1
        if pattern.values:
            high = tuple(value >> 64 for value in pattern.values)
            low = tuple(value & low_mask for value in pattern.values)
            upper = Pattern(high[0], high[-1], values=high)
            lower = Pattern(low[0], low[-1], values=low)
        else:
            if pattern.start >> 64 != pattern.end >> 64:
                raise GenieTgnError('TRex IPv6 counters must stay within one /64 prefix')
            upper = Pattern(pattern.start >> 64, pattern.end >> 64)
            lower = Pattern(pattern.start & low_mask, pattern.end & low_mask, pattern.step)
        return [*_field_vm(stl, packet, offset, 64, upper),
                *_field_vm(stl, packet, offset + 64, 64, lower)]
    if not pattern.variable:
        return []
    if width == 48:
        # An eight-byte write carries six MAC bytes and restores the next two
        # bytes from the template. Later variables overwrite their own fields.
        suffix = int.from_bytes(packet[first + 6:first + 8], 'big')
        wide = Pattern((pattern.start << 16) | suffix, (pattern.end << 16) | suffix,
                       pattern.step << 16, tuple((value << 16) | suffix for value in pattern.values))
        return [wide.flow_var(stl, name, 64), stl.STLVmWrFlowVar(fv_name=name, pkt_offset=first)]
    add_value = 0
    if not 0 <= pattern.end < 1 << width:
        # Keep the VM range within the register and let the packet write wrap.
        span = abs(pattern.end - pattern.start)
        start = span + abs(pattern.step) - 1 if pattern.step < 0 else 0
        add_value = (pattern.start - start + (1 << 31)) % (1 << 32) - (1 << 31)
        pattern = Pattern(start, start + pattern.end - pattern.start, pattern.step)
    var = pattern.flow_var(stl, name, width)
    if width == size * 8 and size in (1, 2, 4, 8):
        return [var, stl.STLVmWrFlowVar(fv_name=name, pkt_offset=first, add_val=add_value)]
    cast_size = next(cast_size for cast_size in (1, 2, 4) if cast_size >= size)
    shift += (cast_size - size) * 8
    return [var, stl.STLVmWrMaskFlowVar(
        fv_name=name, pkt_offset=first, pkt_cast_size=cast_size,
        mask=((1 << width) - 1) << shift, shift=shift, add_value=add_value,
    )]


def _packet_layers(stl, headers):
    first = headers[0] if headers else {}
    if first.get('choice') != 'ethernet':
        raise GenieTgnError('TRex flows must start with an Ethernet header')
    packet = None
    offset = 0
    layers = []
    fields = []
    for header in headers:
        kind = header['choice']
        options = header[kind]
        if kind == 'custom':
            if set(options) - {'bytes'}:
                raise GenieTgnError('TRex custom headers support fixed bytes only')
            layer = stl.Raw(bytes.fromhex(options['bytes']))
        else:
            if kind not in HEADERS:
                raise GenieTgnError('Unsupported TRex packet header: {}'.format(kind))
            constructor, locations = HEADERS[kind]
            if kind in ('icmp', 'icmpv6'):
                if options.get('choice', 'echo') != 'echo':
                    raise GenieTgnError('TRex supports ICMP echo headers')
                options = options.get('echo', {})
            if kind == 'gre' and ('reserved1' in options or options.get('checksum_present', {}).get('value')):
                layer = stl.GRE(chksum_present=1)
            elif kind == 'icmpv6':
                layer = stl.ICMPv6EchoRequest(cksum=0)
            else:
                layer = getattr(stl, constructor)(**TEMPLATE_ADDRESSES.get(kind, {}))
            for name, setting in options.items():
                if name == 'priority' and kind == 'ipv4':
                    if setting.get('choice') != 'raw':
                        raise GenieTgnError('TRex IPv4 priority uses the raw traffic class')
                    setting = setting['raw']
                if isinstance(setting, dict) and setting.get('choice') in ('auto', 'generated'):
                    continue
                if name not in locations or not isinstance(setting, dict) or setting.get('metric_tags'):
                    raise GenieTgnError('Unsupported TRex {} field: {}'.format(kind, name))
                bit, width = locations[name]
                fields.append((offset * 8 + bit, width, Pattern.read(setting, width)))
        packet = layer if packet is None else packet / layer
        layers.append((kind, offset))
        offset += len(layer)
    return bytearray(bytes(packet)), layers, sorted(fields, key=lambda field: field[0])


def _checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(word for word, in struct.iter_unpack('!H', data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


def _checksums(stl, packet, layers, variable):
    """Normalize template checksums and emit recalculation for variable packets."""
    commands = []
    for index in range(len(layers) - 1, -1, -1):
        kind, offset = layers[index]
        if kind == 'ipv4':
            end = offset + (packet[offset] & 15) * 4
            if offset + 20 <= end <= len(packet):
                packet[offset + 10:offset + 12] = b'\0\0'
                struct.pack_into('!H', packet, offset + 10, _checksum(packet[offset:end]))
                if variable:
                    commands.append(stl.STLVmFixIpv4(offset))
        if kind == 'gre' and packet[offset] & 128:
            packet[offset + 4:offset + 6] = b'\0\0'
            struct.pack_into('!H', packet, offset + 4, _checksum(packet[offset:]))
        if kind == 'icmp':
            packet[offset + 2:offset + 4] = b'\0\0'
            struct.pack_into('!H', packet, offset + 2, _checksum(packet[offset:]))
        if kind not in ('udp', 'tcp', 'icmpv6') or index == 0:
            continue
        parent, l3 = layers[index - 1]
        if parent not in ('ipv4', 'ipv6'):
            continue
        protocol = {'udp': 17, 'tcp': 6, 'icmpv6': 58}[kind]
        checksum_at = offset + {'udp': 6, 'tcp': 16, 'icmpv6': 2}[kind]
        payload = packet[offset:]
        if parent == 'ipv4':
            pseudo_header = packet[l3 + 12:l3 + 20] + struct.pack('!BBH', 0, protocol, len(payload))
        else:
            pseudo_header = packet[l3 + 8:l3 + 40] + struct.pack('!I3xB', len(payload), protocol)
        packet[checksum_at:checksum_at + 2] = b'\0\0'
        checksum = _checksum(pseudo_header + packet[offset:])
        struct.pack_into('!H', packet, checksum_at, checksum or 0xffff)
        if variable and kind == 'icmpv6' and parent == 'ipv6':
            commands.append(stl.STLVmFixIcmpv6(l3_offset=l3, l4_offset=offset))
        elif variable and kind in ('tcp', 'udp'):
            l4_type = getattr(stl.CTRexVmInsFixHwCs, 'L4_TYPE_' + kind.upper())
            commands.append(stl.STLVmFixChecksumHw(l3, offset, l4_type))
    return commands


def _packet_size(stl, setting, packet, layers):
    choice = setting['choice']
    if choice == 'fixed':
        minimum = maximum = int(setting[choice])
        steps = {}
    elif choice == 'increment':
        options = setting[choice]
        minimum, maximum = int(options['start']), int(options['end'])
        steps = {'op': 'inc', 'step': int(options['step'])}
    elif choice == 'random':
        options = setting[choice]
        minimum, maximum = int(options['min']), int(options['max'])
        steps = {'op': 'random'}
    else:
        raise GenieTgnError('Unsupported TRex frame size: {}'.format(choice))
    minimum -= 4
    maximum -= 4
    if not max(60, len(packet)) <= minimum <= maximum <= 65531 or steps.get('step', 1) < 1:
        raise GenieTgnError('TRex frame size range must contain the complete headers and an Ethernet FCS')
    packet.extend(bytes(maximum - len(packet)))

    # Initialize the template lengths and update them after every VM trim.
    commands = []
    if steps:
        if choice == 'increment':
            step = steps['step']
            # The trim compiler clamps the variable to the template length,
            # so a padded numeric range would lose its wrap alignment.
            variable = stl.STLVmFlowVar(name='frame_length', size=2,
                                        value_list=list(range(minimum, maximum + 1, step)))
        else:
            variable = stl.STLVmFlowVar(name='frame_length', min_value=minimum,
                                       max_value=maximum, size=2, **steps)
        commands.extend((variable, stl.STLVmTrimPktSize('frame_length')))
    length_positions = {'ipv4': (2, 0), 'ipv6': (4, 40), 'udp': (4, 0)}
    for kind, offset in layers:
        if kind not in length_positions:
            continue
        field, consumed = length_positions[kind]
        struct.pack_into('!H', packet, offset + field, maximum - offset - consumed)
        if steps:
            commands.append(stl.STLVmWrFlowVar(
                fv_name='frame_length', pkt_offset=offset + field, add_val=-offset - consumed))
    return commands


def _build_packet(stl, flow):
    packet, layers, fields = _packet_layers(stl, flow.get('packet', []))
    size_vm = _packet_size(stl, flow.get('size', {'choice': 'fixed', 'fixed': 64}), packet, layers)
    for offset, width, pattern in fields:
        _write_bits(packet, offset, width, pattern.start)
    vm = []
    for offset, width, pattern in fields:
        vm.extend(_field_vm(stl, packet, offset, width, pattern))
    vm.extend(size_vm)
    vm.extend(_checksums(stl, packet, layers, bool(vm)))
    return stl.STLPktBuilder(pkt_buffer=bytes(packet), vm=vm)


def _transmit_mode(stl, flow):
    rate = flow.get('rate', {'choice': 'pps', 'pps': 1000})
    rate_choice = rate['choice']
    if rate_choice not in RATE_UNITS:
        raise GenieTgnError('Unsupported TRex flow rate: {}'.format(rate_choice))
    rate_name, factor = RATE_UNITS[rate_choice]
    value = float(rate[rate_choice]) * factor
    if not isfinite(value) or value <= 0:
        raise GenieTgnError('The TRex flow rate must be finite and positive')
    kwargs = {rate_name: value}

    duration = flow.get('duration', {'choice': 'continuous'})
    choice = duration['choice']
    options = duration.get(choice, {})
    if options.get('gap', 12) != 12 or options.get('delay', {}).get('value', 0):
        raise GenieTgnError('TRex supports the default inter-frame gap and zero start delay')
    if choice == 'continuous':
        return stl.STLTXCont(**kwargs)
    if choice == 'fixed_packets':
        return stl.STLTXSingleBurst(total_pkts=int(options['packets']), **kwargs)
    if choice == 'burst':
        gap = options.get('inter_burst_gap') or {'choice': 'microseconds', 'microseconds': 0}
        unit = gap['choice']
        if unit not in ('nanoseconds', 'microseconds'):
            raise GenieTgnError('TRex inter-burst gap must be in nanoseconds or microseconds')
        ibg = float(gap[unit]) / (1000 if unit == 'nanoseconds' else 1)
        bursts = int(options['bursts'])
        if not isfinite(ibg) or ibg < 0 or bursts < 1:
            raise GenieTgnError('TRex requires a finite nonnegative gap and one or more bursts')
        return stl.STLTXMultiBurst(pkts_per_burst=int(options['packets']), ibg=ibg,
                                  count=bursts, **kwargs)
    raise GenieTgnError('Unsupported TRex flow duration: {}'.format(choice))


def build_stream(stl, flow, pg_id):
    """Create an STL stream from an OTG flow."""
    try:
        packet = _build_packet(stl, flow)
        ethernet = flow['packet'][0]['ethernet']
        src = ethernet.get('src', {}).get('choice') in ('value', 'values', 'increment', 'decrement')
        dst = ethernet.get('dst', {}).get('choice') in ('value', 'values', 'increment', 'decrement')
        return stl.STLStream(
            packet=packet,
            mode=_transmit_mode(stl, flow),
            mac_src_override_by_pkt=src,
            mac_dst_override_mode=stl.STLStreamDstMAC_PKT if dst else stl.STLStreamDstMAC_CFG_FILE,
            flow_stats=stl.STLFlowStats(pg_id=pg_id) if pg_id is not None else None,
        )
    except (KeyError, TypeError, ValueError) as err:
        raise GenieTgnError('Invalid TRex flow {}: {}'.format(flow.get('name'), err)) from err
