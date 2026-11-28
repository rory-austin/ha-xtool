"""Read-only coordinator for the xTool C1 UCP family."""

from __future__ import annotations

import logging

from homeassistant.exceptions import ConfigEntryAuthFailed

from ...coordinator import XtoolCoordinator
from ..base import XtoolDeviceState
from .protocol import UCPPairingFailed, UCPPairingRequired

_LOGGER = logging.getLogger(__name__)


class UCPCoordinator(XtoolCoordinator):
    """Poll device identity and status without exposing machine controls."""

    def build_sensors(self):
        from .entities import build_ucp_sensors

        return build_ucp_sensors(self)

    async def _async_poll(self) -> XtoolDeviceState:
        state = XtoolDeviceState(available=False)
        try:
            if not self.protocol.connected:
                await self.protocol.connect()
            await self.protocol.poll_state(state)  # type: ignore[attr-defined]
            self.device_name = state.device_name or self.device_name
            self.serial_number = state.serial_number or self.serial_number
            if state.firmware_version:
                self.firmware_version = state.firmware_version
            state.available = True
        except (UCPPairingRequired, UCPPairingFailed) as err:
            await self.protocol.disconnect()
            raise ConfigEntryAuthFailed("C1 requires button-authorized pairing") from err
        except Exception as err:
            state.available = False
            _LOGGER.debug("UCP poll failed: %s()", type(err).__name__)
            await self.protocol.disconnect()
        return state
