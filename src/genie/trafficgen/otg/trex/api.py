"""Translate OTG configuration and metrics to the TRex Stateless client."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from importlib import import_module
from uuid import uuid4

import snappi

from genie.harness.exceptions import GenieTgnError

from .capture import Captures, capture_options
from .neighbor import ip_endpoints, prepare_device_flow, resolve_arp, resolve_nd
from .packet import build_stream

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Flow:
    name: str
    profile: str
    tx_name: str
    rx_name: str | None
    pg_id: int | None


class TrexStlApi(snappi.Api):
    """A Snappi-shaped client for a running TRex STL server."""

    def __init__(self, host, port, async_port, timeout, linux_links=None):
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
        self._captures = Captures(self.client)
        self._linux_links = linux_links
        self._initial_links = {}
        self._link_timeout = float(timeout)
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
            self._restore_links(ports)
            self.client.release(ports=sorted(ports))
            self._owned_ports.difference_update(ports)

    def close(self):
        """Remove this session's streams and release its ports."""
        try:
            try:
                self._captures.close()
            finally:
                active = self._profiles & self._profiles_in_state('active')
                if active:
                    self.client.stop(ports=sorted(active))
                self._remove_profiles(self._profiles.copy())
        finally:
            try:
                self._restore_links()
            finally:
                try:
                    if self._linux_links:
                        self._linux_links.close()
                finally:
                    # Never stop streams outside the OTG profiles at disconnect.
                    self.client.disconnect(stop_traffic=False, release_ports=True)

    def _port_map(self, config):
        ports = {}
        available = set(self.client.get_all_ports())
        entries = config.get('ports', [])
        names = [port['name'] for port in entries]
        if len(set(names)) != len(names):
            raise GenieTgnError('TRex OTG port names must be unique')
        for port in entries:
            location = port.get('location', '')
            if not location:
                continue
            if not str(location).isdigit():
                raise GenieTgnError('TRex port {} requires a numeric location'.format(port['name']))
            port_id = int(location)
            if port_id not in available:
                raise GenieTgnError('TRex STL port {} is not available'.format(port_id))
            if port_id in ports.values():
                raise GenieTgnError('TRex OTG port locations must be unique')
            ports[port['name']] = port_id
        remaining = iter(sorted(available.difference(ports.values())))
        for name in names:
            if name not in ports:
                port_id = next(remaining, None)
                if port_id is None:
                    raise GenieTgnError('No STL port is available for {}'.format(name))
                ports[name] = port_id
        return {name: ports[name] for name in names}

    @staticmethod
    def _port_endpoints(flow, ports):
        port = flow['tx_rx']['port']
        tx = port['tx_name']
        rx = port.get('rx_names') or ([port['rx_name']] if port.get('rx_name') else [])
        if (tx not in ports or len(rx) > 1 or (rx and rx[0] not in ports)
                or (not rx and flow.get('metrics', {}).get('enable'))):
            raise GenieTgnError(
                'TRex flow {} needs a configured Tx and, for metrics, one configured Rx port'.format(flow['name'])
            )
        return tx, rx[0] if rx else None

    def _build_flows(self, config, ports, endpoints):
        flows = {}
        streams = {}
        pending_resolution = {}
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
            request = None
            if flow['tx_rx']['choice'] == 'device':
                tx, rx, flow, request = prepare_device_flow(flow, endpoints)
            else:
                tx, rx = self._port_endpoints(flow, ports)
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
            if request is None:
                streams[profile] = build_stream(self.stl, flow, pg_id)
            else:
                pending_resolution[profile] = (request, flow, pg_id)
        return flows, streams, pending_resolution

    def _resolve_flow_streams(self, pending_resolution, ports):
        resolved = {}
        for profile, (request, flow, pg_id) in pending_resolution.items():
            if request not in resolved:
                resolve = resolve_arp if request.target.version == 4 else resolve_nd
                resolved[request] = resolve(self.client, ports[request.port], request)
            # prepare_device_flow already copied the packet headers used here.
            flow['packet'][0]['ethernet']['dst'] = {'choice': 'value', 'value': resolved[request]}
            yield profile, build_stream(self.stl, flow, pg_id)

    def set_config(self, config):
        """Prepare flows, resolve next hops, and install the new streams."""
        data = config.serialize(config.DICT)
        unsupported = sorted(key for key, value in data.items()
                             if value and key not in ('ports', 'flows', 'captures', 'devices'))
        if unsupported:
            raise GenieTgnError('Unsupported TRex OTG configuration sections: {}'.format(', '.join(unsupported)))
        ports = self._port_map(data)
        captures = capture_options(data.get('captures', []), ports)
        endpoints = ip_endpoints(data.get('devices', []), ports)
        flows, streams, pending_resolution = self._build_flows(data, ports, endpoints)
        if self._profiles & self._profiles_in_state('active'):
            raise GenieTgnError('Stop the existing TRex flows before replacing the OTG configuration')
        if self._captures.active:
            raise GenieTgnError('Stop the existing TRex captures before replacing the OTG configuration')

        old_profiles = self._profiles.copy()
        previous_ports = self._owned_ports.copy()
        new_ports = set(ports.values()) - previous_ports
        try:
            if new_ports:
                self.client.acquire(ports=sorted(new_ports), force=False)
                self._owned_ports.update(new_ports)
            streams.update(self._resolve_flow_streams(pending_resolution, ports))
            for profile, stream in streams.items():
                self.client.add_streams(stream, ports=profile)
                self._profiles.add(profile)
        except GenieTgnError:
            self._rollback_install(old_profiles, new_ports)
            raise
        except self.stl.TRexError as err:
            self._rollback_install(old_profiles, new_ports)
            raise GenieTgnError('Could not install the OTG configuration on TRex: {}'.format(err)) from err

        self._config = self.config().deserialize(data)
        self._ports = ports
        self._flows = flows
        self._captures.options = captures
        self._captures.records.clear()
        self._captures.started.clear()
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
        """Control STL traffic, port links, and packet captures."""
        try:
            if state.choice == state.TRAFFIC and state.traffic.choice == state.traffic.FLOW_TRANSMIT:
                self._transmit(state.traffic.flow_transmit)
            elif state.choice == state.PORT and state.port.choice == state.port.CAPTURE:
                self._capture_state(state.port.capture)
            elif state.choice == state.PORT and state.port.choice == state.port.LINK:
                self._link_state(state.port.link)
            else:
                raise GenieTgnError('TRex STL control supports flow transmission, port links, and captures')
        except self.stl.TRexError as err:
            raise GenieTgnError('Could not set TRex control state: {}'.format(err)) from err
        return self.warning()

    def _transmit(self, transmit):
        names = self._selected(transmit.flow_names, self._flows)
        profiles = {self._flows[name].profile for name in names}
        active = self._profiles_in_state('active')
        if transmit.state == transmit.START:
            paused = profiles & self._profiles_in_state('paused')
            if paused:
                self.client.resume(ports=sorted(paused))
            if profiles - active:
                self.client.start(ports=sorted(profiles - active))
        elif transmit.state == transmit.STOP:
            if profiles & active:
                self.client.stop(ports=sorted(profiles & active))
        elif transmit.state == transmit.PAUSE:
            transmitting = profiles & self._profiles_in_state('transmitting')
            if transmitting:
                self.client.pause(ports=sorted(transmitting))
        elif transmit.state == transmit.RESUME:
            paused = profiles & self._profiles_in_state('paused')
            if paused:
                self.client.resume(ports=sorted(paused))
        else:
            raise GenieTgnError('Unsupported TRex flow transmit state: {}'.format(transmit.state))

    def wait_on_traffic(self, ports=None, timeout=None):
        """Wait for OTG flows on the selected transmit ports to finish."""
        port_names = {index: name for name, index in self._ports.items()}
        if isinstance(ports, (str, int)):
            ports = [ports]
        names = self._selected([port_names.get(port, str(port)) for port in ports or ()], self._ports)
        flows = {flow.profile: flow.name for flow in self._flows.values() if flow.tx_name in names}
        interval = 0.01
        started = time.monotonic()
        deadline = None if timeout is None else started + timeout
        active = flows.keys() & self._profiles_in_state('active') if flows else set()
        initially_active = len(active)
        log.info(
            'TRex traffic wait: tx_ports=%s eligible_flows=%d initially_active=%d '
            'criterion=no active STL profiles (including paused) poll_interval=%ss timeout=%s',
            ', '.join(names), len(flows), initially_active, interval,
            'none' if timeout is None else '{}s'.format(timeout))
        while active:
            if deadline is not None and time.monotonic() >= deadline:
                raise GenieTgnError(
                    'Timed out waiting for TRex traffic on {} after {:.3f}s '
                    '({} active flows: {})'.format(
                        ', '.join(names), time.monotonic() - started, len(active),
                        ', '.join(sorted(flows[profile] for profile in active)[:10])))
            time.sleep(interval)
            active = flows.keys() & self._profiles_in_state('active')
        log.info('TRex traffic wait complete: tx_ports=%s elapsed=%.3fs active=0 result=%s',
                 ', '.join(names), time.monotonic() - started,
                 'completed during wait' if initially_active else 'already idle')

    def _capture_state(self, capture):
        names = self._selected(capture.port_names, self._ports)
        if capture.state == capture.START:
            for name in names:
                self._captures.start(name, self._ports[name])
        elif capture.state == capture.STOP:
            for name in names:
                self._captures.stop(name)
        else:
            raise GenieTgnError('Unsupported TRex capture state: {}'.format(capture.state))

    def stop_captures(self):
        self._captures.close()

    def get_capture(self, request):
        """Fetch a configured port's capture as PCAP bytes."""
        name = self._selected([request.port_name], self._ports)[0]
        packet_slice = None
        if request.packets.choice == request.packets.SLICE:
            initial = request.packets.slice.initial
            offset = initial.start - 1
            packet_slice = slice(offset, offset + initial.count)
        try:
            return self._captures.read(name, packet_slice)
        except self.stl.TRexError as err:
            raise GenieTgnError('Could not read TRex capture: {}'.format(err)) from err

    def _link_state(self, request):
        if request.state not in (request.UP, request.DOWN):
            raise GenieTgnError('Unsupported TRex link state: {}'.format(request.state))
        ports = [self._ports[name] for name in self._selected(request.port_names, self._ports)]
        unsupported = [
            port for port in ports if not self._use_linux(port)
            and not self.client.get_port_attr(port).get('is_link_supported')
        ]
        if unsupported:
            raise GenieTgnError('TRex cannot change the link on STL ports {}'.format(unsupported))
        for port in ports:
            previous = self._read_link(port)
            if previous in ('up', 'down'):
                self._initial_links.setdefault(port, previous)
            self._set_link(port, request.state)

    def _use_linux(self, port):
        return self._linux_links is not None and port in self._linux_links.interfaces

    def _read_link(self, port):
        if self._use_linux(port):
            return self._linux_links.get(port)
        return self.client.get_port_attr(port).get('link', '').lower()

    def _set_link(self, port, state):
        if self._use_linux(port):
            self._linux_links.set(port, state == 'up')
        else:
            self.client.set_port_attr(ports=[port], link_up=state == 'up')
        deadline = time.monotonic() + self._link_timeout
        while self._read_link(port) != state:
            if time.monotonic() >= deadline:
                raise GenieTgnError('TRex port {} did not reach link state {}'.format(port, state))
            time.sleep(0.1)

    def _restore_links(self, ports=None):
        for port, state in list(self._initial_links.items()):
            if ports is not None and port not in ports:
                continue
            try:
                if self._read_link(port) != state:
                    self._set_link(port, state)
            except Exception as err:
                log.warning('Could not restore TRex port %s link state: %s', port, err)
            else:
                del self._initial_links[port]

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
        paused = self._profiles_in_state('paused')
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
            if flow.profile in paused:
                metric.transmit = 'paused'
            else:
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
            values = {'location': str(port),
                      'capture': 'started' if name in self._captures.active else 'stopped',
                      'frames_tx': row['opackets'], 'frames_rx': row['ipackets'],
                      'bytes_tx': row['obytes'], 'bytes_rx': row['ibytes'],
                      'frames_tx_rate': row['tx_pps'], 'frames_rx_rate': row['rx_pps'],
                      'bytes_tx_rate': row['tx_bps'] / 8.0, 'bytes_rx_rate': row['rx_bps'] / 8.0}
            link = self._read_link(port)
            if link in ('up', 'down'):
                values['link'] = link
            selected = set(request.column_names or ())
            for field, value in values.items():
                if not selected or field in selected:
                    setattr(metric, field, value)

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
