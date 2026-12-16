"""Translate OTG configuration and metrics to the TRex Stateless client."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from importlib import import_module
from uuid import uuid4

import snappi

from genie.harness.exceptions import GenieTgnError

from .packet import build_stream

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Flow:
    name: str
    profile: str
    tx_name: str
    rx_name: str
    pg_id: int | None


class TrexStlApi(snappi.Api):
    """A Snappi-shaped client for a running TRex STL server."""

    def __init__(self, host, port, async_port, timeout):
        super().__init__()
        try:
            self.stl = import_module('trex.stl.api')
        except Exception as err:
            raise GenieTgnError(
                'The TRex STL Python client is required. Add the interactive directory '
                'from the matching TRex release to PYTHONPATH.'
            ) from err

        self.client = self.stl.STLClient(
            server=host, sync_port=int(port), async_port=int(async_port),
            sync_timeout=float(timeout), async_timeout=float(timeout),
        )
        self._config = self.config()
        self._ports = {}
        self._flows = {}
        self._owned_ports = set()
        self._profiles = set()
        try:
            self.client.connect()
        except self.stl.TRexError as err:
            raise GenieTgnError(
                'Failed to connect to TRex STL at {}:{}: {}'.format(host, port, err)
            ) from err

    def _profiles_in_state(self, state):
        return {str(profile) for profile in self.client.get_profiles_with_state(state)}

    def _remove_profiles(self, profiles):
        if not profiles:
            return
        self.client.remove_all_streams(ports=sorted(profiles))
        self._profiles.difference_update(profiles)

    def _release_ports(self, ports):
        if ports:
            self.client.release(ports=sorted(ports))
            self._owned_ports.difference_update(ports)

    def close(self):
        """Remove this session's streams and release its ports."""
        try:
            active = self._profiles & self._profiles_in_state('active')
            if active:
                self.client.stop(ports=sorted(active))
            self._remove_profiles(self._profiles.copy())
        finally:
            # Never stop streams outside the OTG profiles at disconnect.
            self.client.disconnect(stop_traffic=False, release_ports=True)

    def _port_map(self, config):
        ports = {}
        available = set(self.client.get_all_ports())
        for port in config.get('ports', []):
            location = port.get('location', '')
            if not str(location).isdigit():
                raise GenieTgnError('TRex port {} requires a numeric location'.format(port['name']))
            port_id = int(location)
            if port_id not in available:
                raise GenieTgnError('TRex STL port {} is not available'.format(port_id))
            if port['name'] in ports or port_id in ports.values():
                raise GenieTgnError('TRex OTG port names and locations must be unique')
            ports[port['name']] = port_id
        return ports

    @staticmethod
    def _endpoints(flow, ports):
        tx_rx = flow['tx_rx']
        if tx_rx['choice'] != 'port':
            raise GenieTgnError('TRex flow {} must use port endpoints'.format(flow['name']))
        port = tx_rx['port']
        tx = port['tx_name']
        rx = port.get('rx_names') or ([port['rx_name']] if port.get('rx_name') else [])
        if tx not in ports or len(rx) != 1 or rx[0] not in ports:
            raise GenieTgnError(
                'TRex flow {} needs one configured Tx and one configured Rx port'.format(flow['name'])
            )
        return tx, rx[0]

    def _build_flows(self, config, ports):
        flows = {}
        streams = {}
        occupied = self.client.get_active_pgids()
        used_ids = set(occupied.get('flow_stats', ())) | set(occupied.get('latency', ()))
        used_ids.update(flow.pg_id for flow in self._flows.values())
        sequence = uuid4()
        profile_prefix = sequence.hex
        # Use distinct IDs across configurations and check IDs used by other sessions.
        pg_ids = (pg_id for offset in range(65535)
                  if (pg_id := (sequence.int + offset) % 65535 + 1) not in used_ids)
        for index, flow in enumerate(config.get('flows', [])):
            name = flow['name']
            if name in flows:
                raise GenieTgnError('Duplicate TRex flow name: {}'.format(name))
            tx, rx = self._endpoints(flow, ports)
            if flow.get('egress_packet') or flow.get('payload'):
                raise GenieTgnError('TRex flow {} requires fixed packet headers'.format(name))
            metrics = flow.get('metrics', {})
            unsupported = set(metrics) - {'enable', 'loss', 'timestamps'}
            if metrics.get('timestamps') or unsupported:
                raise GenieTgnError('TRex flow {} supports frame and byte metrics only'.format(name))
            pg_id = next(pg_ids, None) if metrics.get('enable') else None
            if metrics.get('enable') and pg_id is None:
                raise GenieTgnError('No TRex packet group IDs remain for flow metrics')
            profile = '{}.otg_{}_{}'.format(ports[tx], profile_prefix, index)
            flows[name] = Flow(name, profile, tx, rx, pg_id)
            streams[profile] = build_stream(self.stl, flow, pg_id)
        return flows, streams

    def set_config(self, config):
        """Validate the full configuration before acquiring ports or staging streams."""
        data = config.serialize(config.DICT)
        unsupported = sorted(key for key, value in data.items() if value and key not in ('ports', 'flows'))
        if unsupported:
            raise GenieTgnError('Unsupported TRex OTG configuration sections: {}'.format(', '.join(unsupported)))
        ports = self._port_map(data)
        flows, streams = self._build_flows(data, ports)
        if self._profiles & self._profiles_in_state('active'):
            raise GenieTgnError('Stop the existing TRex flows before replacing the OTG configuration')

        old_profiles = self._profiles.copy()
        previous_ports = self._owned_ports.copy()
        new_ports = set(ports.values()) - previous_ports
        try:
            if new_ports:
                self.client.acquire(ports=sorted(new_ports), force=False)
                self._owned_ports.update(new_ports)
            for profile, stream in streams.items():
                self.client.add_streams(stream, ports=profile)
                self._profiles.add(profile)
        except self.stl.TRexError as err:
            self._rollback_install(old_profiles, new_ports)
            raise GenieTgnError('Could not install the OTG configuration on TRex: {}'.format(err)) from err

        self._config = self.config().deserialize(data)
        self._ports = ports
        self._flows = flows
        try:
            self._remove_profiles(old_profiles)
            self._release_ports(previous_ports - set(ports.values()))
        except self.stl.TRexError as err:
            log.warning('The new TRex configuration is active, but old resources could not be removed: %s', err)
        return self.warning()

    def _rollback_install(self, old_profiles, new_ports):
        try:
            # An acquire may succeed on one port before failing on another.
            acquired = new_ports.intersection(self.client.get_acquired_ports())
            self._owned_ports.update(acquired)
            self._remove_profiles(self._profiles - old_profiles)
            self._release_ports(acquired)
        except self.stl.TRexError as err:
            log.warning('TRex rollback could not remove all staged resources: %s', err)

    def get_config(self):
        return self._config.clone()

    def _selected(self, names, available):
        if not names:
            return list(available)
        missing = sorted(set(names) - available.keys())
        if missing:
            raise GenieTgnError('Unknown TRex OTG names: {}'.format(', '.join(missing)))
        return list(dict.fromkeys(names))

    def set_control_state(self, state):
        """Apply start or stop to the named flow profiles."""
        if state.choice != state.TRAFFIC or state.traffic.choice != state.traffic.FLOW_TRANSMIT:
            raise GenieTgnError('TRex STL OTG supports traffic transmit control only')
        transmit = state.traffic.flow_transmit
        names = self._selected(transmit.flow_names, self._flows)
        profiles = {self._flows[name].profile for name in names}
        active = self._profiles_in_state('active')
        try:
            if transmit.state == transmit.START:
                if profiles - active:
                    self.client.start(ports=sorted(profiles - active))
            elif transmit.state == transmit.STOP:
                if profiles & active:
                    self.client.stop(ports=sorted(profiles & active))
            else:
                raise GenieTgnError('Unsupported TRex flow transmit state: {}'.format(transmit.state))
        except self.stl.TRexError as err:
            raise GenieTgnError('Could not {} TRex traffic: {}'.format(transmit.state, err)) from err
        return self.warning()

    @staticmethod
    def _counter(stats, field, port):
        values = stats.get(field, {})
        return values.get(port, values.get(str(port), 0))

    def _flow_metrics(self, request, response):
        names = self._selected(request.flow_names, self._flows)
        flows = [self._flows[name] for name in names if self._flows[name].pg_id is not None]
        if not flows:
            return
        active = self._profiles_in_state('active')
        counters = self.client.get_pgid_stats([flow.pg_id for flow in flows])['flow_stats']
        for flow in flows:
            row = counters.get(flow.pg_id, counters.get(str(flow.pg_id), {}))
            tx = self._ports[flow.tx_name]
            rx = self._ports[flow.rx_name]
            sent = self._counter(row, 'tx_pkts', tx)
            received = self._counter(row, 'rx_pkts', rx)
            metric = response.flow_metrics.add(name=flow.name)
            metric.port_tx = flow.tx_name
            metric.port_rx = flow.rx_name
            metric.transmit = 'started' if flow.profile in active else 'stopped'
            metric.frames_tx = sent
            metric.frames_rx = received
            metric.bytes_tx = self._counter(row, 'tx_bytes', tx)
            metric.bytes_rx = self._counter(row, 'rx_bytes', rx)
            metric.frames_tx_rate = self._counter(row, 'tx_pps', tx)
            metric.frames_rx_rate = self._counter(row, 'rx_pps', rx)
            metric.tx_rate_bytes = self._counter(row, 'tx_bps', tx) / 8.0
            metric.rx_rate_bytes = self._counter(row, 'rx_bps', rx) / 8.0
            metric.loss = max(0, sent - received) * 100.0 / sent if sent else 0.0

    def _port_metrics(self, request, response):
        names = self._selected(request.port_names, self._ports)
        if not names:
            return
        stats = self.client.get_stats(ports=[self._ports[name] for name in names])
        for name in names:
            port = self._ports[name]
            row = stats[port]
            metric = response.port_metrics.add(name=name)
            metric.location = str(port)
            link = self.client.get_port_attr(port).get('link', '').lower()
            if link in ('up', 'down'):
                metric.link = link
            metric.frames_tx = row['opackets']
            metric.frames_rx = row['ipackets']
            metric.bytes_tx = row['obytes']
            metric.bytes_rx = row['ibytes']
            metric.frames_tx_rate = row['tx_pps']
            metric.frames_rx_rate = row['rx_pps']
            metric.bytes_tx_rate = row['tx_bps'] / 8.0
            metric.bytes_rx_rate = row['rx_bps'] / 8.0

    def get_metrics(self, request):
        """Return statistics for configured flows or STL ports."""
        response = self.metrics_response()
        try:
            if request.choice == request.FLOW:
                self._flow_metrics(request.flow, response)
            elif request.choice == request.PORT:
                self._port_metrics(request.port, response)
            else:
                raise GenieTgnError('TRex STL OTG supports flow and port metrics only')
        except self.stl.TRexError as err:
            raise GenieTgnError('Could not read TRex metrics: {}'.format(err)) from err
        return response
