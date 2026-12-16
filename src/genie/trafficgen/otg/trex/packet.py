"""Translate fixed OTG packet headers and transmission modes to TRex STL."""

from math import isfinite

from genie.harness.exceptions import GenieTgnError


HEADER_FIELDS = {
    'ethernet': ('Ether', {'src': 'src', 'dst': 'dst', 'ether_type': 'type'}),
    'vlan': ('Dot1Q', {'id': 'vlan', 'priority': 'prio', 'cfi': 'dei', 'tpid': None}),
    'ipv4': ('IP', {'src': 'src', 'dst': 'dst', 'time_to_live': 'ttl',
                    'identification': 'id', 'protocol': 'proto'}),
    'ipv6': ('IPv6', {'src': 'src', 'dst': 'dst', 'hop_limit': 'hlim',
                     'traffic_class': 'tc', 'flow_label': 'fl', 'next_header': 'nh'}),
    'udp': ('UDP', {'src_port': 'sport', 'dst_port': 'dport'}),
    'tcp': ('TCP', {'src_port': 'sport', 'dst_port': 'dport',
                    'seq_num': 'seq', 'ack_num': 'ack', 'window': 'window'}),
}
RATE_UNITS = {'pps': ('pps', 1), 'bps': ('bps_L2', 1), 'kbps': ('bps_L2', 1000),
              'mbps': ('bps_L2', 1000000), 'gbps': ('bps_L2', 1000000000),
              'percentage': ('percentage', 1)}


def _header_values(header, mapping):
    values = {}
    for name, pattern in header.items():
        choice = pattern.get('choice') if isinstance(pattern, dict) else None
        if name not in mapping:
            if choice in ('auto', 'generated') and not pattern.get('metric_tags'):
                continue
            raise GenieTgnError('Unsupported TRex packet field: {}'.format(name))
        if choice in ('auto', 'generated') and not pattern.get('metric_tags'):
            continue
        if choice != 'value' or pattern.get('metric_tags'):
            raise GenieTgnError('TRex packet field {} requires a fixed value'.format(name))
        value = pattern['value']
        if isinstance(value, str) and value.startswith('0x'):
            value = int(value, 16)
        if name != 'tpid':
            values[mapping[name]] = value
    return values


def _build_packet(stl, flow):
    headers = flow.get('packet', [])
    if not headers or headers[0]['choice'] != 'ethernet':
        raise GenieTgnError('TRex flows must start with an Ethernet header')
    packet = None
    for header in headers:
        choice = header['choice']
        if choice == 'custom':
            if set(header[choice]) - {'bytes'}:
                raise GenieTgnError('TRex custom headers support fixed bytes only')
            packet /= stl.Raw(bytes.fromhex(header[choice]['bytes']))
            continue
        if choice not in HEADER_FIELDS:
            raise GenieTgnError('Unsupported TRex packet header: {}'.format(choice))
        constructor, fields = HEADER_FIELDS[choice]
        values = _header_values(header[choice], fields)
        if choice == 'ethernet' and not {'src', 'dst'} <= values.keys():
            raise GenieTgnError('TRex requires explicit Ethernet source and destination MAC addresses')
        if choice == 'vlan' and 'tpid' in header[choice]:
            if not isinstance(packet.lastlayer(), (stl.Ether, stl.Dot1Q)):
                raise GenieTgnError('A TRex VLAN header must follow Ethernet or another VLAN')
            tpid = header[choice]['tpid'].get('value')
            if tpid is not None:
                packet.lastlayer().type = int(str(tpid), 0)
        if choice == 'vlan' and 'dei' in values:
            # Older Scapy versions bundled with TRex call this bit "id".
            if all(field.name != 'dei' for field in stl.Dot1Q.fields_desc):
                values['id'] = values.pop('dei')
        layer = getattr(stl, constructor)(**values)
        packet = layer if packet is None else packet / layer

    size = flow.get('size', {'choice': 'fixed', 'fixed': 64})
    if size['choice'] != 'fixed':
        raise GenieTgnError('TRex requires a fixed OTG frame size')
    # OTG frame size includes the four bytes of Ethernet FCS added by the link.
    packet_size = int(size['fixed']) - 4
    padding = packet_size - len(packet)
    if packet_size < 60 or padding < 0:
        raise GenieTgnError('OTG frame size is smaller than the Ethernet frame or its headers')
    if padding:
        packet /= stl.Raw(bytes(padding))
    return packet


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
    raise GenieTgnError('Unsupported TRex flow duration: {}'.format(choice))


def build_stream(stl, flow, pg_id):
    """Create an STL stream from the fixed packet and flow configuration."""
    try:
        packet = _build_packet(stl, flow)
        mode = _transmit_mode(stl, flow)
        return stl.STLStream(
            packet=stl.STLPktBuilder(pkt=packet),
            mode=mode,
            mac_src_override_by_pkt=True,
            mac_dst_override_mode=stl.STLStreamDstMAC_PKT,
            flow_stats=stl.STLFlowStats(pg_id=pg_id) if pg_id is not None else None,
        )
    except (KeyError, TypeError, ValueError) as err:
        raise GenieTgnError('Invalid TRex flow {}: {}'.format(flow.get('name'), err)) from err
