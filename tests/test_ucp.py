"""C1 discovery follows Studio's UCP discovery, not the laser UDP probes."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from zeroconf import ServiceStateChange

from custom_components.xtool.discovery import DiscoveredDevice, discover_devices, identify_host
from custom_components.xtool import ucp_discovery
from custom_components.xtool.protocols import DEVICE_MODELS, detect_models, manual_model_options


async def test_identify_c1_by_its_anonymous_connect_rpc_identity():
    """Real ListDevices shape from a C1; its instance id is NOT its serial."""
    reply = {
        "devices": [{
            "id": "12345678901234567",
            "name": "xTool_C1_TEST01",
            "capability": {"device": {
                "id": "12345678901234567",
                "deviceCode": "DQ003",
                "sn": "MXGKTEST0001",
                "deviceName": "xTool_C1_TEST01",
            }},
        }],
        "total": 1,
        "limit": 10,
    }
    response = MagicMock()
    response.status = 200
    response.json = AsyncMock(return_value=reply)
    request = MagicMock()
    request.__aenter__ = AsyncMock(return_value=response)
    request.__aexit__ = AsyncMock(return_value=None)
    session = MagicMock()
    session.post.return_value = request
    session_context = MagicMock()
    session_context.__aenter__ = AsyncMock(return_value=session)
    session_context.__aexit__ = AsyncMock(return_value=None)
    with (
        patch("custom_components.xtool.discovery._probe_v1", AsyncMock(return_value=[])),
        patch("custom_components.xtool.discovery._probe_v2", AsyncMock(return_value=[])),
        patch("aiohttp.ClientSession", return_value=session_context),
    ):
        found = await identify_host("192.0.2.10")
    assert found is not None
    assert found.ip == "192.0.2.10"
    assert found.name == "xTool_C1_TEST01"
    assert found.protocol_version == "UCP"
    assert found.serial_number == "MXGKTEST0001"
    assert found.device_code == "DQ003"
    session.post.assert_called_once()
    args, kwargs = session.post.call_args
    assert args[0] == "https://192.0.2.10:23333/ucp.v1.DeviceService/ListDevices"
    assert kwargs["json"] == {"limit": 10, "offset": 0}
    assert kwargs["allow_redirects"] is False
    assert kwargs["headers"]["Connect-Protocol-Version"] == "1"


async def test_mdns_finds_c1_and_confirms_identity_once_per_address():
    """The C1 advertises both a host and wlan0 service at the same address."""
    info = MagicMock()
    info.async_request = AsyncMock(return_value=True)
    info.parsed_addresses.return_value = ["192.0.2.10"]
    info.port = 23333
    zc = MagicMock()
    zc.async_close = AsyncMock()
    browser = MagicMock()
    browser.async_cancel = AsyncMock()

    def browse(zeroconf, service_type, handlers):
        for name in ("test-wlan0._ucp._tcp.local.", "host.test._ucp._tcp.local."):
            handlers[0](zeroconf, service_type, name, ServiceStateChange.Added)
        return browser

    sentinel = MagicMock()
    with (
        patch("zeroconf.asyncio.AsyncZeroconf", return_value=zc),
        patch("zeroconf.asyncio.AsyncServiceBrowser", side_effect=browse),
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch("asyncio.sleep", AsyncMock()),
        patch.object(ucp_discovery, "identify_ucp_host", AsyncMock(return_value=sentinel)) as probe,
    ):
        assert await ucp_discovery.discover_ucp_devices(timeout=0.01) == [sentinel]
    probe.assert_awaited_once_with("192.0.2.10", timeout=0.01)
    browser.async_cancel.assert_awaited_once()
    zc.async_close.assert_awaited_once()


async def test_network_discovery_includes_ucp_alongside_existing_lasers():
    laser = DiscoveredDevice("192.0.2.11", "xTool P3", "test", "V2")
    cutter = DiscoveredDevice("192.0.2.10", "Craft Cutter", "", "UCP", "MXGKTEST0001", "DQ003")
    with (
        patch("custom_components.xtool.discovery._probe_v1", AsyncMock(return_value=[])),
        patch("custom_components.xtool.discovery._probe_v2", AsyncMock(return_value=[laser])),
        patch.object(ucp_discovery, "discover_ucp_devices", AsyncMock(return_value=[cutter])),
    ):
        assert await discover_devices(timeout=0.01) == [laser, cutter]


async def test_validation_uses_ucp_device_code_even_after_user_renames_c1():
    from custom_components.xtool import protocols
    from custom_components.xtool.protocols.base import ConnectionInfo, DeviceInfo, XtoolDeviceModel

    class Cutter:
        def __init__(self, host, **kwargs):
            self.host = host

        async def connect(self):
            pass

        async def disconnect(self):
            pass

        async def get_device_info(self):
            return DeviceInfo(device_name="Craft cutter", serial_number="MXGKTEST0001")

        async def get_version(self):
            return None

    model = XtoolDeviceModel(
        model_id="C1", name="xTool C1", protocol_version="UCP",
        protocol_class=Cutter, discovery_match=("DQ003", "C1"),
    )
    found = DiscoveredDevice(
        ip="192.0.2.10", name="Craft cutter", version="", protocol_version="UCP",
        serial_number="MXGKTEST0001", device_code="DQ003",
    )
    with (
        patch.object(protocols, "_ALL_MODELS", (model,)),
        patch.object(protocols, "identify_host", AsyncMock(return_value=found)),
    ):
        info = await protocols.validate_connection(found.ip)
    assert isinstance(info, ConnectionInfo)
    assert info.model_id == "C1"
    assert info.protocol_version == "UCP"


def test_c1_has_its_own_protocol_and_manual_setup_option():
    model = DEVICE_MODELS.get("C1_UCP")
    assert model is not None, "C1 must be registered independently of WS-V2 lasers"
    assert model.is_read_only
    assert model.protocol_version == "UCP"
    assert detect_models("xTool_C1_TEST01")[0] is model
    assert detect_models("DQ003")[0] is model
    assert manual_model_options()["C1_UCP"] == "xTool C1"


async def test_mdns_socket_failure_does_not_break_legacy_discovery():
    laser = DiscoveredDevice(ip="192.0.2.11", name="xTool F1", version="1")
    with (
        patch("custom_components.xtool.discovery._probe_v1", AsyncMock(return_value=[laser])),
        patch("custom_components.xtool.discovery._probe_v2", AsyncMock(return_value=[])),
        patch("zeroconf.asyncio.AsyncZeroconf", side_effect=OSError("no multicast interface")),
    ):
        assert await discover_devices(timeout=0.01) == [laser]


@pytest.mark.parametrize("device", [
    {},
    {"id": "123456789", "deviceCode": "DQ003", "deviceName": "xTool C1"},
    {"sn": "", "deviceCode": "DQ003", "deviceName": "xTool C1"},
    {"sn": "MXGKTEST0001", "deviceCode": 123, "deviceName": "xTool C1"},
])
def test_identity_does_not_fabricate_missing_serial_or_model(device):
    assert ucp_discovery.parse_ucp_identity(
        {"devices": [{"capability": {"device": device}}]}, "192.0.2.10",
    ) is None
