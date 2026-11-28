"""Offline tests for the xTool C1 UCP transport."""

from __future__ import annotations

import json
import struct
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest

from custom_components.xtool.const import XtoolStatus
from custom_components.xtool.protocols.base import XtoolDeviceState
from custom_components.xtool.protocols.ucp.models import XTOOL_C1_UCP
from custom_components.xtool.protocols.ucp.protocol import (
    UCPPairingFailed,
    UCPPairingRequired,
    UCPProtocol,
    _decode_connect_frames,
)


def test_c1_model_is_read_only_and_has_no_unverified_firmware_ids() -> None:
    model = XTOOL_C1_UCP
    assert model.model_id == "C1"
    assert model.protocol_version == "UCP"
    assert model.discovery_match == ("DQ003", "C1")
    assert model.is_read_only is True
    assert not model.firmware_content_id
    assert not model.firmware_machine_type
    assert not model.has_camera
    assert not model.has_flame_alarm


def test_connect_without_saved_token_requires_pairing_before_network() -> None:
    protocol = UCPProtocol("192.0.2.10")
    with pytest.raises(UCPPairingRequired):
        import asyncio
        asyncio.run(protocol.connect())


def test_session_token_is_used_as_bearer_not_permanent_token() -> None:
    protocol = UCPProtocol("192.0.2.10")
    protocol.pairing_token = "permanent-secret"
    protocol.session_token = "session-secret"
    assert protocol._authorization_header() == "Bearer session-secret"
    assert protocol._authorization_header() != "Bearer permanent-secret"


def test_connect_frame_decoder_handles_split_frames() -> None:
    payload = json.dumps({"authState": "AUTH_STATE_TOKEN_AUTHORIZED"}).encode()
    frame = b"\x00" + struct.pack(">I", len(payload)) + payload
    assert _decode_connect_frames([frame[:3], frame[3:8], frame[8:]]) == [
        {"authState": "AUTH_STATE_TOKEN_AUTHORIZED"}
    ]


def test_connect_frame_decoder_rejects_truncated_frame() -> None:
    with pytest.raises(ValueError, match="truncated"):
        _decode_connect_frames([b"\x00\x00\x00\x00\x03{}"])


def test_pairing_failure_reason_is_constrained() -> None:
    assert UCPPairingFailed("timeout").reason == "timeout"
    assert UCPPairingFailed("blocked").reason == "blocked"
    with pytest.raises(ValueError):
        UCPPairingFailed("denied")


async def test_pair_requires_bound_identity_before_sending_permanent_token():
    protocol = UCPProtocol("192.0.2.10")
    protocol.pairing_token = "permanent-secret"
    protocol._post_json = AsyncMock()
    with pytest.raises(UCPPairingRequired):
        await protocol.connect()
    protocol._post_json.assert_not_awaited()


async def test_cached_token_without_trusted_identity_does_not_bootstrap_public_identity():
    protocol = UCPProtocol("192.0.2.10")
    protocol.pairing_token = "SYNTHETIC_PRIOR_TOKEN"
    protocol._post_json = AsyncMock(return_value={"devices": [{
        "id": "untrusted-device", "capability": {"device": {
            "deviceCode": "DQ003", "sn": "MXGKTEST0002",
        }},
    }]})

    with pytest.raises(UCPPairingRequired):
        await protocol.pair()

    assert protocol.expected_serial_number is None
    protocol._post_json.assert_not_awaited()


async def test_new_pairing_without_cached_token_bootstraps_identity_before_pair():
    protocol = UCPProtocol("192.0.2.10")
    protocol._post_json = AsyncMock(side_effect=[
        {"devices": [{"id": "device-1", "capability": {"device": {
            "deviceCode": "DQ003", "sn": "MXGKTEST0001",
        }}}]},
        {"authState": "AUTH_STATE_TOKEN_AUTHORIZED", "token": "new-token",
         "sessionToken": "session-only"},
    ])

    assert await protocol.pair() == "new-token"

    assert protocol.expected_serial_number == "MXGKTEST0001"
    assert protocol._post_json.await_args_list[0].args[0].endswith("/ListDevices")
    assert protocol._post_json.await_args_list[1].args[0].endswith("/Pair")
    assert protocol._post_json.await_args_list[1].args[1] == {"client_info": "Home Assistant"}


async def test_credential_request_uses_bound_device_hostname():
    protocol = UCPProtocol("192.0.2.10", expected_serial_number="MXGKTEST0001")
    protocol.pairing_token = "permanent-secret"
    session, _ = _http_session(payload={
        "authState": "AUTH_STATE_TOKEN_AUTHORIZED", "token": "permanent-secret",
        "sessionToken": "session-secret",
    })
    with patch("custom_components.xtool.protocols.ucp.protocol.aiohttp.ClientSession", return_value=session), \
         patch("custom_components.xtool.protocols.ucp.protocol.aiohttp.TCPConnector"):
        await protocol.pair()
    assert session.post.call_args.kwargs["server_hostname"] == "mxgktest0001.xtooldevice.com"


async def test_authenticated_rpc_requires_bound_identity_before_http():
    protocol = UCPProtocol("192.0.2.10")
    protocol.session_token = "session-secret"
    session, _ = _http_session()
    protocol._session = session
    with pytest.raises(UCPPairingRequired):
        await protocol._post_json("/ucp.v1.DeviceService/GetDevice", {})
    session.post.assert_not_called()


async def test_certificate_error_is_not_retried_with_unverified_tls():
    protocol = UCPProtocol("192.0.2.10", expected_serial_number="MXGKTEST0001")
    protocol.session_token = "session-only"
    session, _ = _http_session()
    session.post.side_effect = aiohttp.ClientSSLError(cast(Any, None), OSError("certificate mismatch"))
    protocol._session = session

    with (
        patch("custom_components.xtool.protocols.ucp.protocol.get_default_no_verify_context") as insecure,
        pytest.raises(aiohttp.ClientSSLError),
    ):
        await protocol._post_json("/ucp.v1.DeviceService/GetDevice", {})

    session.post.assert_called_once()
    insecure.assert_not_called()


@pytest.mark.parametrize("bad_serial", ["", "x.y", "foo/bar", " foo"])
def test_ucp_rejects_serials_unsafe_for_certificate_hostname(bad_serial):
    with pytest.raises(ValueError, match="serial"):
        UCPProtocol("192.0.2.10", expected_serial_number=bad_serial)


@pytest.mark.asyncio
async def test_pair_persists_rotated_permanent_token_without_logging_it() -> None:
    protocol = UCPProtocol("192.0.2.10", expected_serial_number="MXGKTEST0001")
    saved: list[str] = []
    protocol.on_pairing_token = saved.append
    protocol._post_json = AsyncMock(return_value={
        "authState": "AUTH_STATE_TOKEN_AUTHORIZED",
        "token": "rotated-permanent",
        "sessionToken": "session-value",
    })
    token = await protocol.pair()
    assert token == "rotated-permanent"
    assert saved == ["rotated-permanent"]
    assert protocol.session_token == "session-value"
    protocol._post_json.assert_awaited_once_with(
        "/ucp.v1.PairingService/Pair",
        {"client_info": "Home Assistant"},
        authenticated=False,
    )


@pytest.mark.asyncio
async def test_pair_waits_for_button_then_accepts_streamed_authorization() -> None:
    protocol = UCPProtocol("192.0.2.10", expected_serial_number="MXGKTEST0001")
    protocol._post_json = AsyncMock(return_value={
        "authState": "AUTH_STATE_WAITING_BUTTON_CONFIRM",
    })
    protocol._watch_pairing = AsyncMock(return_value={
        "authState": "AUTH_STATE_TOKEN_AUTHORIZED",
        "token": "new-permanent",
        "sessionToken": "new-session",
    })
    assert await protocol.pair(timeout=2) == "new-permanent"
    protocol._watch_pairing.assert_awaited_once_with(2)


@pytest.mark.asyncio
async def test_connect_with_stored_token_uses_pair_exchange_and_session_token() -> None:
    protocol = UCPProtocol("192.0.2.10", expected_serial_number="MXGKTEST0001")
    protocol.pairing_token = "permanent"
    protocol._post_json = AsyncMock(return_value={
        "authState": "AUTH_STATE_TOKEN_AUTHORIZED",
        "token": "permanent",
        "sessionToken": "session",
    })
    await protocol.connect()
    assert protocol.connected
    assert protocol.pairing_token == "permanent"
    assert protocol._authorization_header() == "Bearer session"
    await protocol.disconnect()


async def test_connect_network_failure_does_not_request_repairing():
    protocol = UCPProtocol("192.0.2.10", expected_serial_number="MXGKTEST0001")
    protocol.pairing_token = "permanent"
    protocol._post_json = AsyncMock(side_effect=aiohttp.ClientConnectionError)
    with pytest.raises(aiohttp.ClientConnectionError):
        await protocol.connect()


@pytest.mark.asyncio
async def test_poll_reads_device_status_and_firmware() -> None:
    protocol = UCPProtocol("192.0.2.10")
    protocol._post_json = AsyncMock(side_effect=[
        {"devices": [{
            "id": "device-1", "name": "xTool_C1", "capability": {
                "device": {"sn": "SERIAL-1", "deviceName": "xTool_C1", "deviceCode": "DQ003"}
            }
        }]},
        {"id": "device-1", "name": "xTool_C1", "status": "DEVICE_STATUS_BUSY",
         "firmwareVersion": "1.2.3", "capability": {
             "device": {"sn": "SERIAL-1", "deviceCode": "DQ003",
                         "deviceName": "xTool_C1", "firmware": {"version": "1.2.3"}}
         }},
    ])
    state = XtoolDeviceState()
    await protocol.poll_state(state)
    assert state.status == XtoolStatus.BUSY
    assert state.serial_number == "SERIAL-1"
    assert state.firmware_version == "1.2.3"
    calls = protocol._post_json.await_args_list
    assert calls[1].args[0] == "/ucp.v1.DeviceService/GetDevice"
    assert calls[1].args[1] == {"deviceId": "device-1"}


@pytest.mark.asyncio
async def test_unknown_device_status_is_not_guessed_as_idle() -> None:
    protocol = UCPProtocol("192.0.2.10")
    protocol._device_id = "device-1"
    protocol._serial_number = "SERIAL-1"
    protocol._post_json = AsyncMock(return_value={
        "id": "device-1", "status": "MAINTENANCE",
        "capability": {"device": {"sn": "SERIAL-1", "deviceCode": "DQ003"}},
    })
    state = XtoolDeviceState()
    await protocol.poll_state(state)
    assert state.status == XtoolStatus.UNKNOWN


@pytest.mark.parametrize(("reported", "expected"), [
    ("DEVICE_STATUS_IDLE", XtoolStatus.IDLE),
    ("DEVICE_STATUS_BUSY", XtoolStatus.BUSY),
    (1, XtoolStatus.IDLE),
    (2, XtoolStatus.BUSY),
    (True, XtoolStatus.UNKNOWN),
    ("DEVICE_STATUS_UNSPECIFIED", XtoolStatus.UNKNOWN),
    ("DEVICE_STATUS_MAINTENANCE", XtoolStatus.UNKNOWN),
    ("DEVICE_STATUS_OFFLINE", XtoolStatus.UNKNOWN),
])
def test_device_status_uses_protobuf_json_enum_names(reported, expected):
    assert UCPProtocol._map_device_status(reported) == expected


def _http_session(status=200, payload=None, chunks=()):
    response = MagicMock()
    response.status = status
    response.json = AsyncMock(return_value=payload or {})

    async def stream(_size):
        for chunk in chunks:
            yield chunk

    response.content.iter_chunked.side_effect = stream
    request = MagicMock()
    request.__aenter__ = AsyncMock(return_value=response)

    request.__aexit__ = AsyncMock(return_value=None)
    session = MagicMock()
    session.post.return_value = request
    session.close = AsyncMock()
    context = MagicMock()
    context.__aenter__ = AsyncMock(return_value=session)
    context.__aexit__ = AsyncMock(return_value=None)
    return session, context


@pytest.mark.parametrize("status", [401, 403])
async def test_authenticated_rpc_rejection_requests_reauthentication(status):
    protocol = UCPProtocol("192.0.2.10", expected_serial_number="MXGKTEST0001")
    protocol.session_token = "session-only"
    session, _ = _http_session(status=status)
    protocol._session = session
    with pytest.raises(UCPPairingRequired):
        await protocol._post_json("/ucp.v1.DeviceService/GetDevice", {"deviceId": "test"})
    assert protocol.session_token == ""
    assert not protocol.connected


async def test_authenticated_rpc_never_follows_redirects_or_sends_permanent_token():
    protocol = UCPProtocol("192.0.2.10", expected_serial_number="MXGKTEST0001")
    protocol.pairing_token = "permanent-only"
    protocol.session_token = "session-only"
    session, _ = _http_session(payload={"id": "test"})
    protocol._session = session
    assert await protocol._post_json("/ucp.v1.DeviceService/GetDevice", {}) == {"id": "test"}
    args, kwargs = session.post.call_args
    assert kwargs["allow_redirects"] is False
    assert kwargs["headers"]["Authorization"] == "Bearer session-only"
    assert "permanent-only" not in str(session.post.call_args)


async def test_authenticated_rpc_requires_session_before_sending():
    protocol = UCPProtocol("192.0.2.10", expected_serial_number="MXGKTEST0001")
    protocol.pairing_token = "permanent-only"
    session, _ = _http_session()
    protocol._session = session
    with pytest.raises(UCPPairingRequired):
        await protocol._post_json("/ucp.v1.DeviceService/GetDevice", {})
    session.post.assert_not_called()


async def test_watch_pairing_rejects_end_stream_metadata_even_if_it_contains_auth_fields():
    protocol = UCPProtocol("192.0.2.10", expected_serial_number="MXGKTEST0001")
    payload = json.dumps({
        "authState": "AUTH_STATE_TOKEN_AUTHORIZED", "token": "not-authorization",
        "sessionToken": "not-a-session", "error": {"code": "unavailable"},
    }).encode()
    frame = b"\x02" + struct.pack(">I", len(payload)) + payload
    _, context = _http_session(chunks=[frame[:3], frame[3:]])
    with (
        patch("aiohttp.ClientSession", return_value=context),
        patch("aiohttp.TCPConnector"),
        pytest.raises(UCPPairingFailed, match="blocked"),
    ):
        await protocol._watch_pairing(1)


async def test_pair_reads_real_connect_envelopes_and_keeps_tokens_out_of_logs(caplog):
    protocol = UCPProtocol("192.0.2.10", expected_serial_number="MXGKTEST0001")
    protocol._post_json = AsyncMock(return_value={"authState": "AUTH_STATE_WAITING_BUTTON_CONFIRM"})
    payload = json.dumps({
        "authState": "AUTH_STATE_TOKEN_AUTHORIZED",
        "token": "test-permanent", "sessionToken": "test-session",
    }).encode()
    frame = b"\x00" + struct.pack(">I", len(payload)) + payload
    session, context = _http_session(chunks=[frame[:2], frame[2:6], frame[6:]])
    with patch("aiohttp.ClientSession", return_value=context), patch("aiohttp.TCPConnector"):
        assert await protocol.pair(timeout=1) == "test-permanent"
    assert protocol.session_token == "test-session"
    assert session.post.call_args.kwargs["allow_redirects"] is False
    assert "test-permanent" not in caplog.text
    assert "test-session" not in caplog.text


@pytest.mark.parametrize("bad_token", [123, {}, ["token"]])
def test_authorization_rejects_non_string_session_tokens(bad_token):
    protocol = UCPProtocol("192.0.2.10")
    with pytest.raises(UCPPairingFailed):
        protocol._accept_authorization({
            "authState": "AUTH_STATE_TOKEN_AUTHORIZED",
            "token": "permanent", "sessionToken": bad_token,
        })


def test_explicit_unknown_status_clears_a_previous_idle_reading():
    assert UCPProtocol._map_device_status("DEVICE_STATUS_MAINTENANCE") == XtoolStatus.UNKNOWN


async def test_c1_rejects_a_different_model_at_the_selected_ip():
    protocol = UCPProtocol("192.0.2.10")
    protocol._post_json = AsyncMock(return_value={"devices": [{
        "id": "other-device", "capability": {"device": {
            "deviceCode": "OTHER", "sn": "OTHER-SERIAL", "deviceName": "Other device",
        }},
    }]})
    with pytest.raises(ValueError, match="C1"):
        await protocol.get_device_info()


async def test_authenticated_identity_must_match_the_discovered_serial():
    protocol = UCPProtocol("192.0.2.10")
    protocol._post_json = AsyncMock(side_effect=[
        {"devices": [{"id": "device-1", "capability": {"device": {
            "deviceCode": "DQ003", "sn": "SERIAL-1", "deviceName": "C1",
        }}}]},
        {"id": "device-1", "name": "C1", "capability": {"device": {
            "deviceCode": "DQ003", "sn": "SERIAL-2", "deviceName": "C1",
        }}},
    ])
    with pytest.raises(ValueError, match="identity"):
        await protocol.get_device_info()


async def test_expected_serial_mismatch_stops_before_authenticated_rpc():
    protocol = UCPProtocol("192.0.2.10", expected_serial_number="MXGKTEST0001")
    protocol.session_token = "session-only"
    protocol._post_json = AsyncMock(return_value={"devices": [{
        "id": "device-1", "capability": {"device": {
            "deviceCode": "DQ003", "sn": "MXGKTEST0002", "deviceName": "C1",
        }},
    }]})
    with pytest.raises(ValueError, match="configured serial"):
        await protocol.get_device_info()
    assert protocol._post_json.await_count == 1
