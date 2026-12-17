"""Link control for STL ports and Linux-backed virtual ports."""

import json
import re
from uuid import uuid4

from genie.harness.exceptions import GenieTgnError

INTERFACE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}')


class LinuxLinks:
    """Use a dedicated pyATS management connection for Linux netdevices."""

    def __init__(self, testbed, settings):
        try:
            self.device = testbed.devices[settings['device']]
            self.interfaces = {int(port): name for port, name in settings['interfaces'].items()}
        except (AttributeError, KeyError, TypeError, ValueError) as err:
            raise GenieTgnError('TRex link_control needs a management device and STL port/interface map') from err
        if (len(set(self.interfaces.values())) != len(self.interfaces) or
                any(not isinstance(name, str) or not INTERFACE.fullmatch(name)
                    for name in self.interfaces.values())):
            raise GenieTgnError('TRex link_control requires unique Linux interface names')
        self.via = settings.get('via')
        self.alias = 'trex_link_' + uuid4().hex
        self.connection = None

    def _execute(self, command):
        if self.connection is None:
            connection = self.device.instantiate(via=self.via, alias=self.alias)
            try:
                connection.connect()
            except Exception:
                self.device.destroy(alias=self.alias)
                raise
            self.connection = connection
        return self.connection.execute(command)

    def get(self, port):
        name = self.interfaces[port]
        try:
            output = self._execute('ip -j link show dev {}'.format(name))
            flags = json.loads(output)[0]['flags']
        except (IndexError, KeyError, TypeError, ValueError) as err:
            raise GenieTgnError('Could not read Linux link state for {}'.format(name)) from err
        return 'up' if 'UP' in flags else 'down'

    def set(self, port, up):
        name = self.interfaces[port]
        self._execute('ip link set dev {} {}'.format(name, 'up' if up else 'down'))

    def close(self):
        if self.connection:
            try:
                self.device.destroy(alias=self.alias)
            finally:
                self.connection = None
