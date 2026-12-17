"""Exercise TRex OTG selection and the STL boundary without a server."""

import struct
import unittest
from ipaddress import IPv6Address
from types import SimpleNamespace
from unittest.mock import Mock, patch

from genie.harness.exceptions import GenieTgnError
from genie.trafficgen.otg.trex.api import TrexStlApi
from genie.trafficgen.otg.trex.capture import capture_options
from genie.trafficgen.otg.trex.implementation import TrexOtg
from genie.trafficgen.otg.trex.neighbor import NeighborRequest, resolve_nd
from genie.trafficgen.otg.trex.packet import Pattern, _transmit_mode
from pyats.topology import loader


class StlError(Exception):
    """Stand-in for the exception class in the optional TRex client."""


class TestTrexOtg(unittest.TestCase):
    def setUp(self):
        self.device = loader.load({
            'devices': {'trex': {
                'os': 'otg', 'platform': 'trex', 'type': 'tgn',
                'connections': {'tgn': {
                    'class': 'genie.trafficgen.TrafficGen',
                    'ip': '192.0.2.10', 'port': 14501, 'async_port': 14500,
                }},
            }},
            'topology': {'trex': {'interfaces': {
                'p0': {'type': 'ethernet', 'location': '0'},
                'p1': {'type': 'ethernet', 'location': '1'},
            }}},
        }).devices['trex']
        self.client = Mock()
        self.client.get_all_ports.return_value = [0, 1]
        self.client.get_active_pgids.return_value = {'flow_stats': [], 'latency': []}
        self.client.get_pgid_stats.return_value = {'flow_stats': {}}
        self.client.get_profiles_with_state.return_value = []
        self.client.get_acquired_ports.return_value = []
        factory = Mock(return_value=self.client)
        self.stl = SimpleNamespace(STLClient=factory, TRexError=StlError)
        self.tgn = self.device.instantiate(via='tgn')
        self.addCleanup(self.tgn.disconnect)

    def connect(self):
        with patch('genie.trafficgen.otg.trex.api.import_module', return_value=self.stl):
            self.tgn.connect()
        self.stl.STLClient.assert_called_once_with(
            server='192.0.2.10', sync_port=14501, async_port=14500,
            sync_timeout=30.0, async_timeout=30.0)
        self.client.connect.assert_called_once()

    def add_flow(self, name='flow'):
        flow = self.tgn.config.flows.add(name=name)
        flow.tx_rx.port.tx_name = 'p0'
        flow.tx_rx.port.rx_names = ['p1']
        flow.metrics.enable = True
        return flow

    def add_ipv4_devices(self):
        for port, host, gateway, mac in (
            ('p0', '192.0.2.2', '192.0.2.1', '02:00:00:00:00:02'),
            ('p1', '192.0.2.6', '192.0.2.5', '02:00:00:00:00:06'),
        ):
            device = self.tgn.config.devices.add(name=port + '-host')
            ethernet = device.ethernets.add(name=port + '-eth', mac=mac)
            ethernet.connection.port_name = port
            ethernet.ipv4_addresses.add(name=port + '-ipv4', address=host, prefix=30, gateway=gateway)

    def add_ipv6_devices(self):
        for port, host, mac in (
            ('p0', '2001:db8:10::2', '02:00:00:00:00:02'),
            ('p1', '2001:db8:20::2', '02:00:00:00:00:06'),
        ):
            device = self.tgn.config.devices.add(name=port + '-host6')
            ethernet = device.ethernets.add(name=port + '-eth6', mac=mac)
            ethernet.connection.port_name = port
            ethernet.ipv6_addresses.add(name=port + '-ipv6', address=host, prefix=64, gateway='fe80::1')

    def add_device_flow(self, name, family='ipv4', tx='p0', rx='p1'):
        flow = self.tgn.config.flows.add(name=name)
        flow.tx_rx.device.tx_names = [tx + '-' + family]
        flow.tx_rx.device.rx_names = [rx + '-' + family]
        getattr(flow.packet.ethernet(), family)().udp()
        flow.metrics.enable = True
        return flow

    def test_device_flows_resolve_an_unset_or_auto_destination_once(self):
        self.connect()
        self.add_ipv4_devices()
        self.add_device_flow('unset')
        self.add_device_flow('auto').packet[0].dst.choice = 'auto'
        before = self.tgn.config.serialize('dict')
        with (patch('genie.trafficgen.otg.trex.api.resolve_arp', return_value='02:00:00:00:00:01') as arp,
              patch('genie.trafficgen.otg.trex.api.build_stream', return_value=object()) as build):
            self.tgn.set_config(self.tgn.config)

        arp.assert_called_once()
        client, port, request = arp.call_args.args
        self.assertIs(client, self.client)
        self.assertEqual((port, str(request.source), str(request.target)), (0, '192.0.2.2', '192.0.2.1'))
        self.assertEqual(len(build.call_args_list), 2)
        for call in build.call_args_list:
            packet = call.args[1]['packet']
            self.assertEqual(packet[0]['ethernet']['src']['value'], '02:00:00:00:00:02')
            self.assertEqual(packet[0]['ethernet']['dst']['value'], '02:00:00:00:00:01')
            self.assertEqual(packet[1]['ipv4']['dst']['value'], '192.0.2.6')
        self.assertEqual(self.tgn.get_config().serialize('dict'), before)

    def test_manual_destination_takes_precedence_over_static_gateway_mac(self):
        self.connect()
        self.add_ipv4_devices()
        self.tgn.config.devices[0].ethernets[0].ipv4_addresses[0].gateway_mac.value = '02:00:00:00:00:01'
        self.add_device_flow('gateway')
        self.add_device_flow('manual').packet[0].dst.value = '02:00:00:00:00:09'
        with (patch('genie.trafficgen.otg.trex.api.resolve_arp') as arp,
              patch('genie.trafficgen.otg.trex.api.build_stream', return_value=object()) as build):
            self.tgn.set_config(self.tgn.config)

        arp.assert_not_called()
        macs = [call.args[1]['packet'][0]['ethernet']['dst']['value'] for call in build.call_args_list]
        self.assertEqual(macs, ['02:00:00:00:00:01', '02:00:00:00:00:09'])

    def test_arp_failure_releases_new_ports_without_installing_streams(self):
        self.connect()
        self.add_ipv4_devices()
        self.add_device_flow('unresolved')
        self.client.get_acquired_ports.return_value = [0, 1]
        error = GenieTgnError('TRex ARP timed out')
        with patch('genie.trafficgen.otg.trex.api.resolve_arp', side_effect=error):
            with self.assertRaisesRegex(GenieTgnError, 'ARP timed out'):
                self.tgn.set_config(self.tgn.config)
        self.client.add_streams.assert_not_called()
        self.client.release.assert_called_once_with(ports=[0, 1])
        self.assertEqual(len(self.tgn.get_config().flows), 0)

    def test_ipv6_resolves_same_link_local_gateway_by_port_and_preserves_manual_mac(self):
        self.connect()
        self.add_ipv6_devices()
        self.add_device_flow('default', 'ipv6')
        self.add_device_flow('auto', 'ipv6', tx='p1', rx='p0').packet[0].dst.choice = 'auto'
        self.add_device_flow('manual', 'ipv6').packet[0].dst.value = '02:00:00:00:00:09'
        with (patch('genie.trafficgen.otg.trex.api.resolve_nd', side_effect=[
                  '02:00:00:00:00:01', '02:00:00:00:00:05']) as nd,
              patch('genie.trafficgen.otg.trex.api.resolve_arp') as arp,
              patch('genie.trafficgen.otg.trex.api.build_stream', return_value=object()) as build):
            self.tgn.set_config(self.tgn.config)

        arp.assert_not_called()
        self.assertEqual([(call.args[1], str(call.args[2].target)) for call in nd.call_args_list], [
            (0, 'fe80::1'), (1, 'fe80::1'),
        ])
        flows = {call.args[1]['name']: call.args[1]['packet'] for call in build.call_args_list}
        self.assertEqual(flows['default'][0]['ethernet']['dst']['value'], '02:00:00:00:00:01')
        self.assertEqual(flows['auto'][0]['ethernet']['dst']['value'], '02:00:00:00:00:05')
        self.assertEqual(flows['manual'][0]['ethernet']['dst']['value'], '02:00:00:00:00:09')
        self.assertEqual(flows['default'][1]['ipv6']['dst']['value'], '2001:db8:20::2')

    def test_ipv6_resolution_uses_solicited_node_multicast_and_validates_advertisement(self):
        from scapy.layers.inet6 import (
            ICMPv6ND_NA, ICMPv6ND_NS, ICMPv6NDOptDstLLAddr, ICMPv6NDOptSrcLLAddr, IPv6, in6_chksum,
        )
        from scapy.layers.l2 import Ether

        source_mac, gateway_mac = '02:00:00:00:00:02', '02:00:00:00:00:01'
        request = NeighborRequest('p0', IPv6Address('2001:db8:10::2'), source_mac, IPv6Address('fe80::1:2345'))
        reply = (Ether(src=gateway_mac, dst=source_mac)
                 / IPv6(src=str(request.target), dst=str(request.source), hlim=255)
                 / ICMPv6ND_NA(tgt=str(request.target), S=1) / ICMPv6NDOptDstLLAddr(lladdr=gateway_mac))
        bad_hop_limit = reply.copy()
        bad_hop_limit[IPv6].hlim = 64
        bad_hop_limit[ICMPv6NDOptDstLLAddr].lladdr = '02:00:00:00:00:07'
        bad_checksum = reply.copy()
        bad_checksum[ICMPv6ND_NA].cksum = 0
        bad_checksum[ICMPv6NDOptDstLLAddr].lladdr = '02:00:00:00:00:08'
        self.client.start_capture.return_value = {'id': 9}

        def fetch(_capture_id, frames, **_):
            frames.extend({'binary': bytes(frame)} for frame in (bad_hop_limit, bad_checksum, reply))

        self.client.fetch_capture_packets.side_effect = fetch
        self.assertEqual(resolve_nd(self.client, 0, request), gateway_mac)
        sent = Ether(bytes(self.client.push_packets.call_args.args[0]))
        self.assertEqual((sent.dst, sent[IPv6].dst, sent[IPv6].hlim), ('33:33:ff:01:23:45', 'ff02::1:ff01:2345', 255))
        self.assertEqual(sent[ICMPv6ND_NS].tgt, str(request.target))
        self.assertEqual(sent[ICMPv6NDOptSrcLLAddr].lladdr, source_mac)
        self.assertEqual(in6_chksum(58, sent[ICMPv6ND_NS], bytes(sent[ICMPv6ND_NS])), 0)
        self.client.stop_capture.assert_called_once_with(9)

    def test_public_connection_selects_stl(self):
        self.assertIsInstance(self.tgn, TrexOtg)
        self.connect()
        self.assertIsInstance(self.tgn.api, TrexStlApi)
        self.assertEqual([port.location for port in self.tgn.config.ports], ['0', '1'])
        self.client.acquire.assert_not_called()

    def test_configure_and_control_only_requested_profiles(self):
        self.connect()
        self.add_flow('first')
        self.add_flow('second')
        with patch('genie.trafficgen.otg.trex.api.build_stream', return_value=object()):
            self.tgn.set_config(self.tgn.config)
        self.client.acquire.assert_called_once_with(ports=[0, 1], force=False)
        first, second = [args.kwargs['ports'] for args in self.client.add_streams.call_args_list]
        self.assertNotEqual(first, second)
        self.assertEqual([flow.name for flow in self.tgn.get_config().flows], ['first', 'second'])

        self.tgn.start_traffic(traffic_streams=['first'])
        self.client.start.assert_called_once_with(ports=[first])

        self.client.get_profiles_with_state.return_value = [first]
        self.client.get_pgid_stats.return_value = {'flow_stats': {}}
        self.tgn.stop_traffic(traffic_streams=['first'])
        self.client.stop.assert_called_once_with(ports=[first])

    def test_metrics_use_the_configured_receive_port(self):
        self.connect()
        self.add_flow()
        with patch('genie.trafficgen.otg.trex.api.build_stream', return_value=object()) as build:
            self.tgn.set_config(self.tgn.config)

        pg_id = build.call_args.args[2]
        self.client.get_pgid_stats.return_value = {'flow_stats': {pg_id: {
            'tx_pkts': {0: 100, 'total': 100},
            'rx_pkts': {0: 8, 1: 90, 'total': 98},
            'rx_bps': {1: 640},
        }}}
        request = self.tgn.api.metrics_request()
        request.choice = request.FLOW
        metrics = self.tgn.get_metrics(request).flow_metrics[0]
        self.assertEqual((metrics.frames_tx, metrics.frames_rx, metrics.loss), (100, 90, 10))
        self.assertEqual(metrics.rx_rate_bytes, 80)
        self.assertEqual(metrics.port_rx, 'p1')

    def test_validation_happens_before_port_acquisition(self):
        self.connect()
        flow = self.add_flow()
        flow.tx_rx.port.rx_names = ['p0', 'p1']
        with self.assertRaisesRegex(GenieTgnError, 'for metrics, one configured Rx'):
            self.tgn.set_config(self.tgn.config)
        self.client.acquire.assert_not_called()
        self.client.add_streams.assert_not_called()

    def test_apply_replaces_traffic_without_restarting_protocols(self):
        self.connect()
        self.add_flow()
        with patch('genie.trafficgen.otg.trex.api.build_stream', return_value=object()):
            self.tgn.set_config(self.tgn.config)
            old_profile = self.client.add_streams.call_args.kwargs['ports']
            self.client.get_profiles_with_state.return_value = [old_profile]
            self.client.stop.side_effect = (
                lambda **_: setattr(self.client.get_profiles_with_state, 'return_value', [])
            )
            self.client.get_pgid_stats.return_value = {'flow_stats': {}}
            self.client.get_stats.return_value = {
                index: dict(opackets=0, ipackets=0, obytes=0, ibytes=0, tx_pps=0,
                            rx_pps=0, tx_bps=0, rx_bps=0) for index in range(2)
            }
            self.client.get_port_attr.return_value = {'link': 'UP'}
            self.assertTrue(self.tgn.apply_configuration(self.tgn.get_config(), wait_time=0))

        new_profile = self.client.add_streams.call_args.kwargs['ports']
        self.assertNotEqual(old_profile, new_profile)
        self.client.stop.assert_called_once_with(ports=[old_profile])
        self.client.remove_all_streams.assert_called_once_with(ports=[old_profile])
        self.client.start.assert_called_once_with(ports=[new_profile])

    def test_failed_install_releases_acquired_ports(self):
        self.connect()
        self.add_flow()
        self.client.add_streams.side_effect = StlError('server rejected the stream')
        self.client.get_acquired_ports.return_value = [0, 1]
        with patch('genie.trafficgen.otg.trex.api.build_stream', return_value=object()):
            with self.assertRaisesRegex(GenieTgnError, 'server rejected the stream'):
                self.tgn.set_config(self.tgn.config)
        self.client.release.assert_called_once_with(ports=[0, 1])
        self.assertEqual(len(self.tgn.get_config().flows), 0)

    def test_disconnect_removes_stl_profiles_without_resetting_ports(self):
        self.connect()
        self.add_flow()
        with patch('genie.trafficgen.otg.trex.api.build_stream', return_value=object()):
            self.tgn.set_config(self.tgn.config)
        profile = self.client.add_streams.call_args.kwargs['ports']
        self.client.get_pgid_stats.return_value = {'flow_stats': {}}
        self.tgn.disconnect()
        self.client.remove_all_streams.assert_called_once_with(ports=[profile])
        self.client.disconnect.assert_called_once_with(stop_traffic=False, release_ports=True)
        self.client.reset.assert_not_called()

    def test_pause_and_resume_nested_transmit_state(self):
        self.connect()
        self.add_flow()
        self.client.get_pgid_stats.return_value = {'flow_stats': {}}
        with patch('genie.trafficgen.otg.trex.api.build_stream', return_value=object()):
            self.tgn.set_config(self.tgn.config)
        profile = self.client.add_streams.call_args.kwargs['ports']
        state = self.tgn.api.control_state()
        state.traffic.flow_transmit.flow_names = ['flow']
        state.traffic.flow_transmit.state = 'pause'
        self.client.get_profiles_with_state.side_effect = (
            lambda requested: [profile] if requested == 'transmitting' else []
        )
        self.tgn.set_state(state)
        self.client.pause.assert_called_once_with(ports=[profile])
        state.traffic.flow_transmit.state = 'resume'
        self.client.get_profiles_with_state.side_effect = (
            lambda requested: [profile] if requested == 'paused' else []
        )
        self.tgn.set_state(state)
        self.client.resume.assert_called_once_with(ports=[profile])

    def test_wait_on_traffic_only_waits_for_selected_transmit_ports(self):
        self.connect()
        self.add_flow()
        self.client.get_pgid_stats.return_value = {'flow_stats': {}}
        with patch('genie.trafficgen.otg.trex.api.build_stream', return_value=object()):
            self.tgn.set_config(self.tgn.config)
        profile = self.client.add_streams.call_args.kwargs['ports']
        self.client.get_profiles_with_state.return_value = [profile]
        self.tgn.wait_on_traffic(['p1'], timeout=0)
        with self.assertRaisesRegex(GenieTgnError, 'Timed out'):
            self.tgn.wait_on_traffic([0], timeout=0)
        self.client.get_profiles_with_state.side_effect = [[profile], []]
        with self.assertLogs('genie.trafficgen.otg.trex.api', level='INFO') as logs:
            self.tgn.wait_on_traffic(timeout=1)
        self.assertIn('initially_active=1', logs.output[0])
        self.assertIn('criterion=no active STL profiles (including paused)', logs.output[0])
        self.assertIn('result=completed during wait', logs.output[1])
        self.client.get_profiles_with_state.side_effect = None
        self.client.get_profiles_with_state.return_value = []
        with self.assertLogs('genie.trafficgen.otg.trex.api', level='INFO') as logs:
            self.tgn.wait_on_traffic(timeout=0)
        self.assertIn('result=already idle', logs.output[1])

    def test_capture_only_uses_requested_ports_and_repeated_reads(self):
        self.connect()
        capture = self.tgn.config.captures.add(name='sample', port_names=['p1'])
        capture.filters.add().ipv4.protocol.value = '11'
        self.tgn.set_config(self.tgn.config)
        self.client.start_capture.return_value = {'id': 9}
        self.client.stop_capture.side_effect = (
            lambda _id, output: output.append({'ts': 0.5, 'binary': bytes(64)})
        )
        self.tgn.start_capture(['p1'])
        args = self.client.start_capture.call_args.kwargs
        self.assertEqual(args['rx_ports'], [1])
        self.assertEqual(args['tx_ports'], [1])
        self.assertIn('ip[9:1]', args['bpf_filter'])
        self.tgn.stop_capture(['p1'])
        request = self.tgn.api.capture_request()
        request.port_name = 'p1'
        first = self.tgn.api.get_capture(request)
        self.assertEqual(struct.unpack_from('<I', first)[0], 0xa1b2c3d4)
        self.assertEqual(len(first), 24 + 16 + 64)
        self.assertEqual(first, self.tgn.api.get_capture(request))

    def test_native_link_changes_are_verified_and_restored(self):
        self.connect()
        self.tgn.set_config(self.tgn.config)
        links = {0: 'UP', 1: 'UP'}
        self.client.get_port_attr.side_effect = (
            lambda port: {'is_link_supported': True, 'link': links[port]}
        )
        self.client.set_port_attr.side_effect = (
            lambda ports, link_up: links.update({port: 'UP' if link_up else 'DOWN' for port in ports})
        )
        state = self.tgn.api.control_state()
        state.port.link.port_names = ['p0']
        state.port.link.state = 'down'
        self.tgn.set_state(state)
        self.assertEqual(links, {0: 'DOWN', 1: 'UP'})
        self.tgn.disconnect()
        self.assertEqual(links, {0: 'UP', 1: 'UP'})


class TestTrexFlowPatterns(unittest.TestCase):
    def test_wrap_matches_the_configured_counter_step(self):
        stl = Mock()
        Pattern(92, 104, 4).flow_var(stl, 'size', 16)
        args = stl.STLVmFlowVar.call_args.kwargs
        self.assertEqual((args['min_value'], args['max_value'], args['step']), (92, 107, 4))
        Pattern(64, 60, -2).flow_var(stl, 'ttl', 8)
        args = stl.STLVmFlowVar.call_args.kwargs
        self.assertEqual((args['min_value'], args['max_value'], args['step']), (59, 64, 2))

    def test_multiburst_converts_nanoseconds_to_microseconds(self):
        stl = Mock()
        _transmit_mode(stl, {'duration': {'choice': 'burst', 'burst': {
            'packets': 4, 'bursts': 3,
            'inter_burst_gap': {'choice': 'nanoseconds', 'nanoseconds': 5000},
        }}})
        stl.STLTXMultiBurst.assert_called_once_with(pkts_per_burst=4, count=3, ibg=5, pps=1000)

    def test_capture_filter_combines_vlan_and_ipv4(self):
        result = capture_options([{'port_names': ['p1'], 'filters': [
            {'choice': 'vlan', 'vlan': {'id': {'value': '07'}}},
            {'choice': 'ipv4', 'ipv4': {'src': {
                'value': 'c6336414', 'mask': 'fffffffd', 'negate': True,
            }}},
        ]}], {'p0': 0, 'p1': 1})
        self.assertEqual(list(result), ['p1'])
        self.assertIn('vlan and ip and not', result['p1'].bpf)
        self.assertIn('ip[12:4] & 0xfffffffd', result['p1'].bpf)

    def test_capture_filter_matches_zero_ipv6_words_without_a_full_mask(self):
        result = capture_options([{'port_names': ['p1'], 'filters': [
            {'choice': 'ipv6', 'ipv6': {'src': {'value': '20010db8000100000000000000000001'}}},
        ]}], {'p1': 1})
        self.assertIn('(ip6[16:4] = 0x0)', result['p1'].bpf)
        self.assertNotIn('& 0xffffffff', result['p1'].bpf)
