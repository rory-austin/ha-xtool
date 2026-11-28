"""C1 idle monitoring replayed from a physically authorized hardware capture."""

from copy import deepcopy
import json
from pathlib import Path
from unittest.mock import AsyncMock

from custom_components.xtool.const import XtoolStatus
from custom_components.xtool.protocols import DEVICE_MODELS
from custom_components.xtool.protocols.base import XtoolDeviceState

from .c1_capture import FIRMWARE, GET_DEVICE, INSTANCE_ID, LIST_DEVICES, NAME, SERIAL

JOB_CAPTURE = json.loads(Path(__file__).with_name("c1_job_capture.json").read_text())


async def test_real_c1_idle_identity_and_repeated_status_reads():
    protocol = DEVICE_MODELS["C1_UCP"].protocol_class("192.0.2.10")

    async def reply(path, payload, *, authenticated=True):
        if path == "/ucp.v1.DeviceService/ListDevices":
            assert not authenticated
            return deepcopy(LIST_DEVICES)
        assert authenticated
        if path == "/ucp.v1.DeviceService/GetDevice":
            assert payload == {"deviceId": INSTANCE_ID}
            return deepcopy(GET_DEVICE)
        if path.endswith("/ListJobs"):
            if payload.get("status") == "JOB_RUNNING":
                return deepcopy(JOB_CAPTURE["list_running"])
            if payload.get("status") == "JOB_PAUSED":
                return deepcopy(JOB_CAPTURE["list_paused"])
            return deepcopy(JOB_CAPTURE["list_jobs"])
        assert path.endswith("/GetJob")
        assert payload == {"jobId": JOB_CAPTURE["get_job"]["jobId"]}
        return deepcopy(JOB_CAPTURE["get_job"])

    protocol._post_json = AsyncMock(side_effect=reply)
    info = await protocol.get_device_info()
    assert info.serial_number == SERIAL
    assert info.device_name == NAME
    assert info.main_firmware == FIRMWARE
    for _ in range(3):
        state = XtoolDeviceState()
        await protocol.poll_state(state)
        assert state.available
        assert state.status == XtoolStatus.IDLE
        assert state.serial_number == SERIAL
        assert state.firmware_version == FIRMWARE
    assert sum(
        call.args[0] == "/ucp.v1.DeviceService/ListDevices"
        for call in protocol._post_json.await_args_list
    ) == 1
