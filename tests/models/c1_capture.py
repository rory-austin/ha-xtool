"""Sanitized fields captured from a real C1 during a read-only local test.

ListDevices was read before pairing; GetDevice after physical button approval.
The device reported DEVICE_STATUS_IDLE and firmwareVersion 1.0.0. Fields not
retained in the safe capture are omitted, not inferred. Serial, instance ID,
name and address are replaced. No pairing or session credentials are retained.
"""

SERIAL = "MXGKTEST0001"
INSTANCE_ID = "12345678901234567"
NAME = "xTool_C1_TEST01"
FIRMWARE = "1.0.0"

LIST_DEVICES = {
    "devices": [{
        "id": INSTANCE_ID,
        "name": NAME,
        "capability": {"device": {
            "id": INSTANCE_ID,
            "deviceCode": "DQ003",
            "sn": SERIAL,
            "deviceName": NAME,
        }},
    }],
    "total": 1,
    "limit": 10,
}

GET_DEVICE = {
    "id": INSTANCE_ID,
    "name": NAME,
    "status": "DEVICE_STATUS_IDLE",
    "firmwareVersion": FIRMWARE,
    "capability": {"device": {
        "deviceCode": "DQ003",
        "sn": SERIAL,
        "deviceName": NAME,
        "firmware": {"version": FIRMWARE},
    }},
}
