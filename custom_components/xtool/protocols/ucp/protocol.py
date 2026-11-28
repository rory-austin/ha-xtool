"""Read-only Connect RPC transport for xTool's UCP devices (C1)."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import struct
from collections.abc import Callable, Iterable
from typing import Any

import aiohttp
from homeassistant.util.ssl import get_default_no_verify_context, get_default_context

from ...const import XtoolStatus
from ..base import DeviceInfo, XtoolDeviceState, XtoolProtocol

_LOGGER = logging.getLogger(__name__)
UCP_PORT = 23333
UCP_TIMEOUT = 10.0


class UCPPairingRequired(Exception):
    """No permanent pairing token is stored for this device."""


class UCPPairingFailed(Exception):
    """Pairing did not complete; reason is ``timeout`` or ``blocked``."""

    def __init__(self, reason: str) -> None:
        if reason not in ("timeout", "blocked"):
            raise ValueError("reason must be 'timeout' or 'blocked'")
        self.reason = reason
        super().__init__(reason)


def _take_complete_connect_frames(pending: bytearray) -> list[tuple[int, dict[str, Any]]]:
    """Keep envelope flags: end-stream metadata is never authorization."""
    frames: list[tuple[int, dict[str, Any]]] = []
    while len(pending) >= 5:
        flags = pending[0]
        length = struct.unpack(">I", pending[1:5])[0]
        if flags not in (0, 2):
            raise ValueError("unsupported Connect frame flags")
        if length > 4 * 1024 * 1024:
            raise ValueError("Connect frame exceeds 4 MiB")
        if len(pending) < 5 + length:
            break
        raw = bytes(pending[5:5 + length])
        del pending[:5 + length]
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError("Connect JSON message must be an object")
        frames.append((flags, value))
    return frames


def _decode_connect_frames(chunks: Iterable[bytes]) -> list[dict[str, Any]]:
    """Decode Connect unary/stream frames, allowing arbitrary chunk splits."""
    pending = bytearray()
    frames: list[dict[str, Any]] = []
    for chunk in chunks:
        pending.extend(chunk)
        frames.extend(message for _, message in _take_complete_connect_frames(pending))
    if pending:
        raise ValueError("truncated Connect frame")
    return frames


class UCPProtocol(XtoolProtocol):
    """C1's secure UCP Connect-JSON client; no mutating RPCs are exposed."""

    def __init__(self, host: str, expected_serial_number: str | None = None) -> None:
        super().__init__(host)
        if expected_serial_number is not None and not re.fullmatch(r"[A-Za-z0-9-]+", expected_serial_number):
            raise ValueError("UCP serial is not safe for a TLS hostname")
        self.expected_serial_number = expected_serial_number
        self.base_url = f"https://{host}:{UCP_PORT}"
        self.pairing_token = ""
        self.session_token = ""
        self.on_pairing_token: Callable[[str], None] | None = None
        self._session: aiohttp.ClientSession | None = None
        self._device: dict[str, Any] = {}
        self._device_id = ""
        self._serial_number = ""
        self._status: XtoolStatus | None = None

    @property
    def connected(self) -> bool:
        return self._session is not None and not self._session.closed and bool(self.session_token)

    def _authorization_header(self) -> str:
        return f"Bearer {self.session_token}"

    async def connect(self) -> None:
        if self.connected:
            return
        if not self.pairing_token:
            raise UCPPairingRequired
        if not self.expected_serial_number:
            raise UCPPairingRequired
        try:
            result = await self._post_json("/ucp.v1.PairingService/Pair", {
                "token": self.pairing_token,
                "client_info": "Home Assistant",
            }, authenticated=False)
            self._accept_authorization(result)
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=UCP_TIMEOUT),
                connector=aiohttp.TCPConnector(ssl=get_default_context()),
            )
        except (UCPPairingRequired, UCPPairingFailed):
            raise
        except ValueError as err:
            raise UCPPairingFailed("blocked") from err

    async def disconnect(self) -> None:
        if self._session is not None:
            await self._session.close()
            self._session = None
        self.session_token = ""
        self._device_id = ""
        self._serial_number = ""

    async def get_version(self) -> str | None:
        info = await self.get_device_info()
        return info.main_firmware or None

    async def get_device_info(self) -> DeviceInfo:
        if not self._device_id:
            listed = await self._post_json("/ucp.v1.DeviceService/ListDevices", {
                "limit": 10, "offset": 0,
            }, authenticated=False)
            self._device = self._select_device(listed)
            discovered_serial = self._device["capability"]["device"]["sn"]
            if self.expected_serial_number and discovered_serial != self.expected_serial_number:
                raise ValueError("UCP discovered identity does not match configured serial")
            self._device_id = self._device.get("id")
            if not isinstance(self._device_id, str) or not self._device_id:
                raise ValueError("UCP ListDevices response is missing device id")
            self._serial_number = discovered_serial
        data = await self._post_json("/ucp.v1.DeviceService/GetDevice", {
            "deviceId": self._device_id,
        })
        self._device = data
        self._status = self._map_device_status(data.get("status"))
        capability_device = ((data.get("capability") or {}).get("device") or {})
        if (
            capability_device.get("deviceCode") != "DQ003"
            or capability_device.get("sn") != self._serial_number
            or data.get("id") != self._device_id
        ):
            raise ValueError("C1 authenticated identity does not match discovery")
        firmware = capability_device.get("firmware") or {}
        firmware_version = str(
            firmware.get("version")
            or data.get("firmwareVersion")
            or data.get("firmware_version")
            or ""
        ).strip()
        return DeviceInfo(
            serial_number=str(capability_device.get("sn") or ""),
            device_name=str(data.get("name") or capability_device.get("deviceName") or ""),
            main_firmware=firmware_version,
            mac_address=str(capability_device.get("macAddress") or ""),
        )

    @staticmethod
    def _map_device_status(status: Any) -> XtoolStatus:
        # Studio's UCP DeviceStatus defines IDLE=1 and BUSY=2. Other
        # values (including OFFLINE and MAINTENANCE) have no honest
        # equivalent in the integration's canonical status enum.
        if isinstance(status, bool):
            return XtoolStatus.UNKNOWN
        if status in (1, "DEVICE_STATUS_IDLE"):
            return XtoolStatus.IDLE
        if status in (2, "DEVICE_STATUS_BUSY"):
            return XtoolStatus.BUSY
        return XtoolStatus.UNKNOWN

    async def poll_state(self, state: XtoolDeviceState) -> None:
        info = await self.get_device_info()
        state.available = True
        state.status = await self._job_status(self._status)
        state.device_name = info.device_name
        state.serial_number = info.serial_number
        state.firmware_version = info.main_firmware

    async def _job_status(self, device_status: XtoolStatus | None) -> XtoolStatus | None:
        """Prefer a current JobService state; terminal history is not device state."""
        base = "/ucp.v1.JobServiceV2/ListJobs"
        job: dict[str, Any] | None = None
        for status in ("JOB_RUNNING", "JOB_PAUSED", None):
            payload: dict[str, Any] = {"limit": 1, "offset": 0}
            if status is not None:
                payload["status"] = status
            response = await self._post_json(base, payload)
            # Protobuf JSON treats omitted or null repeated fields as empty.
            jobs = response.get("jobs")
            if jobs is None:
                jobs = []
            if not isinstance(jobs, list):
                raise ValueError("UCP ListJobs jobs must be a list")
            if jobs:
                job = jobs[0]
                break
        if job is None:
            return device_status
        if not isinstance(job, dict) or not isinstance(job.get("jobId"), str) or not job["jobId"]:
            raise ValueError("UCP ListJobs returned a malformed job")
        detail = await self._post_json(
            "/ucp.v1.JobServiceV2/GetJob", {"jobId": job["jobId"]},
        )
        if detail.get("jobId") != job["jobId"]:
            raise ValueError("UCP GetJob identity does not match listed job")
        status = detail.get("status")
        if isinstance(status, bool):
            return XtoolStatus.UNKNOWN
        if isinstance(status, int):
            # Studio's JobStatusV2 leaves numeric value 4 unassigned.
            status = {
                1: "JOB_QUEUED", 2: "JOB_RUNNING", 3: "JOB_PAUSED",
                5: "JOB_SUCCEEDED", 6: "JOB_FAILED", 7: "JOB_CANCELED",
            }.get(status)
        if not isinstance(status, str):
            return XtoolStatus.UNKNOWN
        if status == "JOB_RUNNING":
            return XtoolStatus.PROCESSING
        if status == "JOB_PAUSED":
            return XtoolStatus.PAUSED
        if status in {"JOB_QUEUED", "JOB_SUCCEEDED", "JOB_FAILED", "JOB_CANCELED"}:
            return device_status
        return XtoolStatus.UNKNOWN


    async def pair(self, timeout: float = 60.0) -> str:
        """Run Studio's Pair + WatchPairing sequence and return permanent token."""
        if self.pairing_token and not self.expected_serial_number:
            raise UCPPairingRequired
        try:
            await self._ensure_pairing_identity()
            payload = {"client_info": "Home Assistant"}
            if self.pairing_token:
                payload["token"] = self.pairing_token
            response = await self._post_json("/ucp.v1.PairingService/Pair", payload, authenticated=False)
            if response.get("authState") == "AUTH_STATE_WAITING_BUTTON_CONFIRM":
                _LOGGER.info("UCP device %s asks for a button press to pair", self.host)
                response = await self._watch_pairing(timeout)
            self._accept_authorization(response)
            return self.pairing_token
        except UCPPairingFailed:
            raise
        except asyncio.TimeoutError as err:
            raise UCPPairingFailed("timeout") from err
        except (aiohttp.ClientError, ValueError, KeyError) as err:
            raise UCPPairingFailed("blocked") from err

    def _accept_authorization(self, response: dict[str, Any]) -> None:
        state = response.get("authState")
        if state == "AUTH_STATE_WAITING_BUTTON_CONFIRM":
            raise UCPPairingRequired
        if state == "AUTH_STATE_DENIED":
            raise UCPPairingFailed("blocked")
        if state != "AUTH_STATE_TOKEN_AUTHORIZED":
            raise UCPPairingFailed("blocked")
        token = response.get("token") or self.pairing_token
        session_token = response.get("sessionToken")
        if not isinstance(token, str) or not token or not isinstance(session_token, str) or not session_token:
            raise UCPPairingFailed("blocked")
        previous_token = self.pairing_token
        self.pairing_token = str(token)
        self.session_token = str(session_token)
        if self.pairing_token != previous_token and self.on_pairing_token is not None:
            self.on_pairing_token(self.pairing_token)

    async def _watch_pairing(self, timeout: float) -> dict[str, Any]:
        body = b"\x00" + struct.pack(">I", 2) + b"{}"
        headers = {
            "Content-Type": "application/connect+json",
            "Connect-Protocol-Version": "1",
            "x-pair-client": "Home Assistant",
        }
        async with asyncio.timeout(timeout):
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=timeout),
                connector=aiohttp.TCPConnector(ssl=get_default_context()),
            ) as session:
                async with session.post(
                    self.base_url + "/ucp.v1.PairingService/WatchPairing",
                    data=body, headers=headers, allow_redirects=False,
                    server_hostname=self._tls_hostname(),
                ) as response:
                    if 300 <= response.status < 400:
                        raise UCPPairingFailed("blocked")
                    if response.status in (403, 409, 503):
                        raise UCPPairingFailed("blocked")
                    if response.status == 410:
                        raise UCPPairingFailed("timeout")
                    response.raise_for_status()
                    pending = bytearray()
                    async for chunk in response.content.iter_chunked(4096):
                        pending.extend(chunk)
                        for flags, message in _take_complete_connect_frames(pending):
                            if flags & 2:
                                raise UCPPairingFailed("blocked")
                            if message.get("authState") == "AUTH_STATE_TOKEN_AUTHORIZED":
                                return message
                            if message.get("authState") == "AUTH_STATE_DENIED":
                                raise UCPPairingFailed("blocked")
                            if message.get("authState") in ("AUTH_STATE_TIMEOUT", "AUTH_STATE_BUTTON_TIMEOUT"):
                                raise UCPPairingFailed("timeout")
                    if pending:
                        raise UCPPairingFailed("blocked")
                    raise UCPPairingFailed("timeout")

    async def _post_json(self, path: str, payload: dict[str, Any], *, authenticated: bool = True) -> dict[str, Any]:
        if authenticated and not self.session_token:
            raise UCPPairingRequired
        if not self.expected_serial_number and not path.endswith("/ListDevices"):
            raise UCPPairingRequired
        headers = {"Content-Type": "application/json", "Connect-Protocol-Version": "1"}
        if authenticated and self.session_token:
            headers["Authorization"] = self._authorization_header()
        session = self._session
        own_session = session is None
        if own_session:
            anonymous_discovery = path.endswith("/ListDevices") and not self.expected_serial_number
            session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=UCP_TIMEOUT),
                connector=aiohttp.TCPConnector(ssl=(
                    get_default_no_verify_context() if anonymous_discovery else get_default_context()
                )),
            )
        try:
            assert session is not None
            async with session.post(
                self.base_url + path, json=payload, headers=headers,
                allow_redirects=False,
                **({"server_hostname": self._tls_hostname()} if self.expected_serial_number else {}),
            ) as response:
                if response.status in (401, 403):
                    self.session_token = ""
                    raise UCPPairingRequired
                if 300 <= response.status < 400:
                    raise ValueError("UCP redirects are not allowed")
                response.raise_for_status()
                result = await response.json(content_type=None)
                if not isinstance(result, dict):
                    raise ValueError("UCP response must be a JSON object")
                return result
        finally:
            if own_session:
                await session.close()

    def _tls_hostname(self) -> str:
        if not self.expected_serial_number:
            raise UCPPairingRequired
        return f"{self.expected_serial_number.lower()}.xtooldevice.com"

    async def _ensure_pairing_identity(self) -> None:
        if self.expected_serial_number:
            return
        listed = await self._post_json(
            "/ucp.v1.DeviceService/ListDevices", {"limit": 10, "offset": 0},
            authenticated=False,
        )
        device = self._select_device(listed)
        serial = device["capability"]["device"]["sn"]
        if not re.fullmatch(r"[A-Za-z0-9-]+", serial):
            raise ValueError("UCP serial is not safe for a TLS hostname")
        self.expected_serial_number = serial
        self._serial_number = serial

    @staticmethod
    def _select_device(response: dict[str, Any]) -> dict[str, Any]:
        devices = response.get("devices")
        if isinstance(devices, list):
            for device in devices:
                if not isinstance(device, dict):
                    continue
                capability = device.get("capability")
                info = capability.get("device") if isinstance(capability, dict) else None
                if (
                    isinstance(info, dict) and info.get("deviceCode") == "DQ003"
                    and isinstance(info.get("sn"), str) and info["sn"]
                ):
                    return device
        raise ValueError("UCP ListDevices returned no C1 identity")
