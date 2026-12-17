"""Select the TRex STL client with os: otg and platform: trex."""

from urllib.parse import urlsplit

from genie.harness.exceptions import GenieTgnError
from genie.trafficgen.otg.implementation import Otg


class TrexOtg(Otg):
    """Drive a running TRex STL server through the OTG configuration model."""

    SUPPORTED_PLATFORMS = ('trex',)
    DEFAULT_PLATFORM = 'trex'
    SUPPORTED_TRANSPORTS = ('stl',)
    DEFAULT_TRANSPORT = 'stl'

    def _validate_connection_options(self):
        if self.ext:
            raise GenieTgnError('The TRex OTG backend uses the STL client directly. Remove ext.')

    def _default_location(self):
        host = str(self.connection_info.get('ip', '127.0.0.1'))
        if ':' in host and not host.startswith('['):
            host = '[{}]'.format(host)
        return '{}:{}'.format(host, self.connection_info.get('port', 4501))

    def _create_api(self):
        from .api import TrexStlApi
        from .link import LinuxLinks

        try:
            address = urlsplit('//' + self.location)
            port = address.port
        except ValueError as err:
            raise GenieTgnError('Invalid TRex location {!r}'.format(self.location)) from err
        if not address.hostname or any((address.path, address.username, address.query, address.fragment)):
            raise GenieTgnError('TRex location must be a hostname or host:port')

        settings = self.connection_info.get('link_control')
        optional = {}
        if settings:
            optional['linux_links'] = LinuxLinks(self.device.testbed, settings)
        return TrexStlApi(
            host=address.hostname,
            port=port or 4501,
            async_port=self.connection_info.get('async_port', 4500),
            timeout=self.timeout,
            **optional,
        )

    def _close_api(self):
        self._api.close()

    def wait_on_traffic(self, ports=None, timeout=None):
        """Wait for OTG traffic on the named ports or STL port indexes."""
        self._require_api().wait_on_traffic(ports, timeout)

    def _stop_applied_configuration(self, stop_max_time):
        if self._controller_has_flows:
            self.translation_engine.stop_traffic(max_time=stop_max_time)
        self._api.stop_captures()

    def _start_applied_configuration(self, wait_time):
        # Take the baseline before sending finite bursts. The lab owns BIRD.
        self.clear_statistics()
        if self.config.flows:
            self.start_traffic(wait_time=wait_time)
