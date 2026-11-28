"""UCP selection, setup and reauthentication without any live device access."""

from unittest.mock import AsyncMock, patch

import aiohttp
import pytest
from homeassistant.config_entries import ConfigEntryState
from homeassistant.exceptions import ConfigEntryAuthFailed
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.xtool.const import DOMAIN, XtoolStatus
from custom_components.xtool.discovery import DiscoveredDevice
from custom_components.xtool.protocols import validate_connection, validate_with_model
from custom_components.xtool.protocols.base import ConnectionInfo, DeviceInfo
from custom_components.xtool.protocols.ucp import UCPPairingRequired, UCPProtocol, XTOOL_C1_UCP

from .conftest import build_coordinator


async def test_c1_validation_requests_pairing_without_triggering_a_button_prompt():
    found = DiscoveredDevice(
        ip="192.0.2.10", name="Craft cutter", version="", protocol_version="UCP",
        serial_number="MXGKTEST0001", device_code="DQ003",
    )
    with patch("custom_components.xtool.protocols.identify_host", AsyncMock(return_value=found)):
        assert await validate_connection(found.ip) == "pairing_required"
    assert await validate_with_model(found.ip, "C1", "UCP") == "pairing_required"


async def test_c1_initial_pairing_binds_discovered_serial_before_pairing():
    found = DiscoveredDevice(
        ip="192.0.2.10", name="Craft cutter", version="", protocol_version="UCP",
        serial_number="MXGKTEST0001", device_code="DQ003",
    )
    seen: list[str | None] = []

    async def pair(protocol, timeout):
        seen.append(protocol.expected_serial_number)
        protocol.pairing_token = "paired-token"

    with (
        patch("custom_components.xtool.protocols.identify_host", AsyncMock(return_value=found)),
        patch.object(UCPProtocol, "pair", pair),
        patch.object(UCPProtocol, "get_device_info", AsyncMock(return_value=DeviceInfo(
            device_name="Craft cutter", serial_number="MXGKTEST0001",
        ))),
        patch.object(UCPProtocol, "get_version", AsyncMock(return_value=None)),
    ):
        result = await validate_connection(
            found.ip, pairing_token="", pairing_timeout=1,
        )
    assert isinstance(result, ConnectionInfo)
    assert seen == ["MXGKTEST0001"]


async def test_c1_cached_token_does_not_bind_anonymous_discovery_serial():
    found = DiscoveredDevice(
        ip="192.0.2.10", name="Craft cutter", version="", protocol_version="UCP",
        serial_number="MXGKTEST0001", device_code="DQ003",
    )
    post_json = AsyncMock(return_value={
        "authState": "AUTH_STATE_TOKEN_AUTHORIZED",
        "token": "SYNTHETIC_PRIOR_TOKEN", "sessionToken": "session-only",
    })
    with (
        patch("custom_components.xtool.protocols.identify_host", AsyncMock(return_value=found)),
        patch.object(UCPProtocol, "_post_json", post_json),
    ):
        result = await validate_connection(
            found.ip, pairing_token="SYNTHETIC_PRIOR_TOKEN",
        )

    assert result == "pairing_required"
    post_json.assert_not_awaited()


async def test_c1_validation_forwards_explicit_pairing_and_persists_permanent_token():
    info = DeviceInfo(device_name="Craft cutter", serial_number="MXGKTEST0001")

    async def pair(protocol, timeout):
        assert protocol.pairing_token == "previous-permanent"
        assert timeout == 7
        protocol.pairing_token = "rotated-permanent"
        protocol.session_token = "session-only"

    with (
        patch.object(UCPProtocol, "pair", pair),
        patch.object(UCPProtocol, "get_device_info", AsyncMock(return_value=info)),
        patch.object(UCPProtocol, "get_version", AsyncMock(return_value=None)),
    ):
        result = await validate_with_model(
            "192.0.2.10", "C1", "UCP",
            pairing_token="previous-permanent", pairing_timeout=7,
        )
    assert isinstance(result, ConnectionInfo)
    assert result.pairing_token == "rotated-permanent"
    assert result.protocol_version == "UCP"


async def test_c1_entry_uses_and_refreshes_its_stored_pairing_token(hass):
    entry = MockConfigEntry(
        domain=DOMAIN, unique_id="MXGKTEST0001",
        data={"host": "192.0.2.10", "model_key": "C1_UCP",
              "device_name": "Craft cutter", "serial_number": "MXGKTEST0001",
              "pairing_token": "stored-permanent"},
    )
    entry.add_to_hass(hass)

    async def connect(protocol):
        assert protocol.pairing_token == "stored-permanent"
        assert protocol.expected_serial_number == "MXGKTEST0001"
        protocol.session_token = "session-only"
        protocol.pairing_token = "refreshed-permanent"
        protocol.on_pairing_token("refreshed-permanent")

    async def poll(protocol, state):
        state.available = True
        state.status = XtoolStatus.BUSY
        state.serial_number = "MXGKTEST0001"
        state.device_name = "Craft cutter"
        state.firmware_version = "1.2.3"

    with (
        patch.object(UCPProtocol, "connect", connect),
        patch.object(UCPProtocol, "poll_state", poll),
    ):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
        assert entry.state is ConfigEntryState.LOADED
        assert entry.data["pairing_token"] == "refreshed-permanent"
        assert hass.states.get("sensor.xtool_c1_mxgktest0001_status").state == "busy"
        assert entry.runtime_data.firmware_version == "1.2.3"
        await hass.config_entries.async_unload(entry.entry_id)
        await hass.async_block_till_done()


async def test_c1_revoked_session_starts_reauthentication(hass, config_entry):
    coordinator = build_coordinator(hass, XTOOL_C1_UCP)
    coordinator.protocol.connected = True
    coordinator.protocol.poll_state = AsyncMock(side_effect=UCPPairingRequired)
    coordinator.protocol.disconnect = AsyncMock()
    with pytest.raises(ConfigEntryAuthFailed):
        await coordinator._async_poll()
    coordinator.protocol.disconnect.assert_awaited_once()


async def test_c1_network_outage_is_not_a_pairing_failure(hass, config_entry):
    coordinator = build_coordinator(hass, XTOOL_C1_UCP)
    coordinator.protocol.connected = True
    coordinator.protocol.poll_state = AsyncMock(side_effect=aiohttp.ClientConnectionError)
    coordinator.protocol.disconnect = AsyncMock()
    assert (await coordinator._async_poll()).available is False
    coordinator.protocol.disconnect.assert_awaited_once()


def test_c1_has_only_status_and_an_ip_diagnostic(hass, config_entry):
    coordinator = build_coordinator(hass, XTOOL_C1_UCP)
    sensors = coordinator.build_sensors()
    assert [sensor.translation_key for sensor in sensors] == ["ip_address"]
    assert not XTOOL_C1_UCP.has_bt_accessories
    assert coordinator.build_buttons() == []
    assert coordinator.build_switches() == []
    assert coordinator.build_updates() == []
