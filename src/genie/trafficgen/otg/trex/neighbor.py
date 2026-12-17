"""Compile OTG IP endpoints and resolve their Ethernet next hops."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv6Address, IPv6Interface
from time import monotonic, sleep

from genie.harness.exceptions import GenieTgnError

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Endpoint:
    port: str
    interface: IPv4Interface | IPv6Interface
    mac: str
    gateway: IPv4Address | IPv6Address
    gateway_mac: str | None


@dataclass(frozen=True)
class NeighborRequest:
    port: str
    source: IPv4Address | IPv6Address
    mac: str
    target: IPv4Address | IPv6Address


def _unicast_mac(value):
    if not isinstance(value, str):
        return False
    try:
        octets = bytes.fromhex(value.replace(':', ''))
    except ValueError:
        return False
    return len(octets) == 6 and any(octets) and not octets[0] & 1


def ip_endpoints(devices, ports):
    """Index supported device endpoints by the OTG IP interface name."""
    endpoints = {}
    for device in devices:
        if any(value for key, value in device.items() if key not in ('name', 'ethernets')):
            raise GenieTgnError('TRex device {} supports only Ethernet IPv4 and IPv6 endpoints'.format(device['name']))
        for ethernet in device.get('ethernets', []):
            name = ethernet['name']
            connection = ethernet.get('connection', {})
            port = connection.get('port_name')
            mac = ethernet.get('mac')
            if (connection.get('choice', 'port_name') != 'port_name' or port not in ports
                    or not _unicast_mac(mac)):
                raise GenieTgnError('TRex Ethernet {} requires an OTG port and a unicast MAC'.format(name))
            if any(ethernet.get(key) for key in ('vlans', 'dhcpv4_interfaces', 'dhcpv6_interfaces')):
                raise GenieTgnError('TRex Ethernet {} supports only untagged static IP endpoints'.format(name))
            for family, default_prefix, interface_type, address_type in (
                    ('ipv4', 24, IPv4Interface, IPv4Address), ('ipv6', 64, IPv6Interface, IPv6Address)):
                for address in ethernet.get(family + '_addresses', []):
                    endpoint_name = address['name']
                    if endpoint_name in endpoints:
                        raise GenieTgnError('Duplicate TRex IP endpoint: {}'.format(endpoint_name))
                    try:
                        interface = interface_type('{}/{}'.format(address['address'], address.get('prefix', default_prefix)))
                        gateway = address_type(address['gateway'])
                    except ValueError as err:
                        raise GenieTgnError('Invalid {} address or gateway on TRex endpoint {}'.format(
                            family, endpoint_name)) from err
                    if not _unicast_ip(interface.ip):
                        raise GenieTgnError('TRex endpoint {} requires a unicast IP address'.format(endpoint_name))
                    gateway_mac = address.get('gateway_mac', {})
                    static_mac = None
                    if gateway_mac.get('choice') == 'value':
                        static_mac = gateway_mac.get('value')
                        if not _unicast_mac(static_mac):
                            raise GenieTgnError('TRex endpoint {} requires a unicast gateway MAC'.format(endpoint_name))
                    endpoints[endpoint_name] = Endpoint(port, interface, mac, gateway, static_mac)
    return endpoints


def _unicast_ip(address):
    return (not address.is_multicast and not address.is_unspecified
            and address != IPv4Address('255.255.255.255'))


def _on_link(address, interface):
    return address in interface.network or (address.version == 6 and address.is_link_local)


def _valid_target(target, interface):
    if not _unicast_ip(target) or target == interface.ip or not _on_link(target, interface):
        return False
    network = interface.network
    return not (target.version == 4 and network.prefixlen < 31
                and target in (network.network_address, network.broadcast_address))


def _set_address(header, field, value):
    if header.get(field, {}).get('choice', 'auto') == 'auto':
        header[field] = {'choice': 'value', 'value': str(value)}


def prepare_device_flow(flow, endpoints):
    """Materialize endpoint defaults in a copy of the packet headers."""
    name = flow['name']
    binding = flow['tx_rx']['device']
    tx_names, rx_names = binding.get('tx_names', []), binding.get('rx_names', [])
    if len(tx_names) != 1 or len(rx_names) != 1 or binding.get('bidirectional'):
        raise GenieTgnError('TRex flow {} requires one Tx and one Rx IP endpoint'.format(name))
    try:
        tx, rx = endpoints[tx_names[0]], endpoints[rx_names[0]]
    except KeyError as err:
        raise GenieTgnError('TRex flow {} references an unknown IP endpoint {}'.format(name, err)) from err
    if tx.interface.version != rx.interface.version:
        raise GenieTgnError('TRex flow {} requires IP endpoints of the same address family'.format(name))
    headers = flow.get('packet', [])
    family = 'ipv{}'.format(tx.interface.version)
    if [header['choice'] for header in headers[:2]] != ['ethernet', family]:
        raise GenieTgnError('TRex device flow {} requires untagged Ethernet followed by {}'.format(name, family))

    ethernet = dict(headers[0]['ethernet'])
    ip_header = dict(headers[1][family])
    _set_address(ethernet, 'src', tx.mac)
    _set_address(ip_header, 'src', tx.interface.ip)
    _set_address(ip_header, 'dst', rx.interface.ip)
    packet = [{**headers[0], 'ethernet': ethernet}, {**headers[1], family: ip_header}, *headers[2:]]
    prepared = {**flow, 'packet': packet}

    request = None
    if ethernet.get('dst', {}).get('choice', 'auto') == 'auto':
        on_link = _on_link(rx.interface.ip, tx.interface)
        target = rx.interface.ip if on_link else tx.gateway
        if not _valid_target(target, tx.interface):
            raise GenieTgnError('TRex flow {} requires a directly reachable {} next hop'.format(name, family))
        if not on_link and tx.gateway_mac:
            _set_address(ethernet, 'dst', tx.gateway_mac)
        else:
            request = NeighborRequest(tx.port, tx.interface.ip, tx.mac, target)
    return tx.port, rx.port, prepared, request


def resolve_arp(client, port, request):
    """Send an ARP request and read the reply without changing STL port mode."""
    from scapy.layers.l2 import ARP, Ether
    from scapy.packet import Raw

    source = str(request.source)
    target = str(request.target)
    packet = Ether(src=request.mac, dst='ff:ff:ff:ff:ff:ff') / ARP(
        op=1, hwsrc=request.mac, psrc=source, pdst=target)
    packet /= Raw(b'\x00' * (60 - len(packet)))

    def reply_mac(frame):
        arp = frame.getlayer(ARP)
        if (arp and arp.op == 2 and arp.psrc == target and arp.pdst == source
                and arp.hwdst.lower() == request.mac.lower()):
            return arp.hwsrc

    bpf = 'arp and arp[6:2] = 2 and arp[14:4] = {} and arp[24:4] = {}'.format(
        int(request.target), int(request.source))
    return _resolve(client, port, request, 'ARP', packet, bpf, reply_mac)


def resolve_nd(client, port, request):
    """Resolve an IPv6 next hop with a solicited-node Neighbor Solicitation."""
    from scapy.layers.inet6 import (
        ICMPv6ND_NA, ICMPv6ND_NS, ICMPv6NDOptDstLLAddr, ICMPv6NDOptSrcLLAddr,
        IPv6, IPv6ExtHdrFragment, in6_chksum,
    )
    from scapy.layers.l2 import Ether

    source, target = str(request.source), str(request.target)
    suffix = request.target.packed[-3:]
    multicast = IPv6Address(int(IPv6Address('ff02::1:ff00:0')) | int.from_bytes(suffix, 'big'))
    multicast_mac = '33:33:ff:' + ':'.join('{:02x}'.format(octet) for octet in suffix)
    packet = (Ether(src=request.mac, dst=multicast_mac)
              / IPv6(src=source, dst=str(multicast), hlim=255)
              / ICMPv6ND_NS(tgt=target) / ICMPv6NDOptSrcLLAddr(lladdr=request.mac))

    def reply_mac(frame):
        ip = frame.getlayer(IPv6)
        na = ip.getlayer(ICMPv6ND_NA) if ip else None
        if (not na or ip.hlim != 255 or ip.dst != source or not _unicast_ip(IPv6Address(ip.src))
                or ip.haslayer(IPv6ExtHdrFragment) or na.code != 0 or not na.S or na.tgt != target
                or frame.dst.lower() != request.mac.lower() or in6_chksum(58, na, bytes(na)) != 0):
            return None
        option = na.getlayer(ICMPv6NDOptDstLLAddr)
        if option and option.len == 1:
            return option.lladdr

    bpf = 'ip6 and dst host {} and ether dst {}'.format(source, request.mac)
    return _resolve(client, port, request, 'ND', packet, bpf, reply_mac)


def _resolve(client, port, request, protocol, packet, bpf, reply_mac):
    from scapy.layers.l2 import Ether

    capture = client.start_capture(
        rx_ports=[port], limit=32, mode='cyclic', bpf_filter=bpf)
    try:
        for _ in range(3):
            client.push_packets(packet, ports=[port])
            deadline = monotonic() + 1
            while monotonic() < deadline:
                replies = []
                client.fetch_capture_packets(capture['id'], replies, pkt_count=32)
                for reply in replies:
                    mac = reply_mac(Ether(reply['binary']))
                    if _unicast_mac(mac):
                        log.info('TRex %s resolved %s on %s (STL %s) to %s',
                                 protocol, request.target, request.port, port, mac)
                        return mac
                sleep(0.1)
    finally:
        client.stop_capture(capture['id'])
    raise GenieTgnError('TRex {} timed out on {} (STL {}): target {}, source {}'.format(
        protocol, request.port, port, request.target, request.source))
