# C1 UCP protocol (DQ003)

## Evidence and verification boundary

The C1 descriptor in xTool Studio for macOS 1.10.15 and 1.11.3
(`Contents/Resources/ext.json`) specifies `deviceCode: DQ003`,
`machineType: CUTTER`, `protocolVersion: UCP`, `channelType: connect-rpc`,
`port: 23333`, `secure: true`, and `skipTokenExchange: false` for both
Wi-Fi and USB. It has no laser power (`defaultPower: [0, 0]`).

The detailed wire schemas and authorization flow below come from Studio
1.11.3's `app.asar` member
`.vite/renderer/packages/shared-cdn/core/atomm-sharedworker.esm.Dg2mqREy.js`.
Its source-region labels include `src/ucp/ucp_proto.ts`,
`src/ucp/ucp_config.ts`, `src/ucp/parse-ucp-device.ts`, and the UCP
pairing service. Discovery is also described in
`.vite/build/discover-worker.9dcafa40.cjs`.

**Checked on a real C1:** mDNS advertisement, TLS reachability,
anonymous `ListDevices`, and rejection of unauthenticated `GetDevice`
and `GetDeviceCapability` (HTTP 401, `unauthenticated`); physical-button
pairing; authenticated identity; repeated idle-status reads; and reconnecting
with the permanent token to obtain a new session without another button press.
Authenticated `GetDevice` reported `DEVICE_STATUS_IDLE` and firmware version
`1.0.0` (both its top-level `firmwareVersion` and
`capability.device.firmware.version`). This is the device's reported version,
not a claim about current firmware releases or individual controller versions.
Active-job status, power-cycle recovery and revoked authorization have not
been verified on hardware. No cutting, feeding, cleaning, calibration or
firmware-update requests were sent. Pairing credentials stayed in process
memory and are not part of the retained capture.

## Discovery and identity

C1 advertises `_ucp._tcp.local.` on the LAN. The observed service names
were `<instance-id>-wlan0._ucp._tcp.local.` and
`host.<instance-id>._ucp._tcp.local.`, both resolving to the same IPv4
address and port 23333. The wlan0 record includes TXT properties such as
`deviceId`, `deviceName`, `deviceSN`, and `port`; not all are present
on every service.
Deduplicate addresses and confirm identity with `ListDevices` rather than
using the service instance ID as a serial number.

Connect unary requests use HTTPS POST, `Content-Type: application/json`
and `Connect-Protocol-Version: 1`. The C1 presents a publicly trusted
Let's Encrypt certificate whose device-specific DNS name is the lowercase
physical serial under `xtooldevice.com`; connecting to its LAN IP alone
causes a hostname mismatch. The observed SANs are
`<serial-lowercase>.xtooldevice.com` and
`*.<serial-lowercase>.xtooldevice.com`, not `*.xtooldevice.com`.
Connect to the selected LAN address while validating both the normal CA
chain and the device-specific hostname before sending pairing or session
credentials. For saved credentials, use the previously trusted serial,
not an anonymously advertised replacement. Only anonymous initial
`ListDevices` discovery may proceed without hostname verification; bind its
reported serial before opening `Pair`. Never fall back to unverified TLS for
a credential-bearing request, including after a certificate mismatch.
Plain HTTP was not accepted in the observed LAN probe, and redirects must
not carry credentials.

`POST /ucp.v1.DeviceService/ListDevices` is allowlisted before pairing:

```json
{"limit": 10, "offset": 0}
```

Observed response shape (identifiers anonymized):

```json
{
  "devices": [{
    "id": "12345678901234567",
    "name": "xTool_C1_TEST01",
    "capability": {
      "device": {
        "id": "12345678901234567",
        "deviceCode": "DQ003",
        "sn": "MXGKTEST0001",
        "deviceName": "xTool_C1_TEST01"
      }
    }
  }],
  "total": 1,
  "limit": 10
}
```

The numeric `id` routes RPCs. The physical serial is strictly
`capability.device.sn`. The model is `capability.device.deviceCode`;
never infer the model from a user-editable device name or a numeric ID.
An anonymous discovery response may omit firmware entirely.

## Button-authorized pairing

Studio sends `POST /ucp.v1.PairingService/Pair` with JSON:

```json
{"client_info": "client description", "token": "previous permanent token, if any"}
```

The token field is omitted for first pairing. Important response states:

- `AUTH_STATE_TOKEN_AUTHORIZED`: `token` is the permanent pairing
  credential; `sessionToken` is the bearer credential for this session.
- `AUTH_STATE_WAITING_BUTTON_CONFIRM`: requires approval on the device.
  Reconnection must not silently proceed or repeatedly trigger prompts.
- `AUTH_STATE_DENIED`: authorization was refused; stop the attempt.

While awaiting approval, Studio opens
`POST /ucp.v1.PairingService/WatchPairing` with
`Content-Type: application/connect+json`, `Connect-Protocol-Version: 1`,
and `x-pair-client` matching the initial client description.
The request is a Connect envelope containing `{}`: flags byte 0,
4-byte big-endian payload length, then UTF-8 JSON.

Replies use the same envelopes and can be split arbitrarily by the
transport. A terminal `AUTH_STATE_TOKEN_AUTHORIZED` event supplies the
permanent and session tokens. `AUTH_STATE_TIMEOUT` and
`AUTH_STATE_DENIED` are failures. An envelope with flag bit 2 is
end-of-stream metadata, not authorization; its `error` must be handled.
A truncated frame or stream ending without authorization is not success.

Subsequent RPCs use `Authorization: Bearer <sessionToken>`. The permanent
token is only used in `Pair` to obtain a new session. Tokens must never be
written to diagnostic logs or included in captures shared publicly.
HTTP 401/403 responses from authenticated reads require reauthorization,
not a fallback to an anonymous or laser-protocol connection.

## Device reads

`POST /ucp.v1.DeviceService/GetDevice` takes `deviceId` and an optional
`readMask`. Studio requests these protobuf field paths:

```json
{
  "deviceId": "12345678901234567",
  "readMask": "id,name,type,status,firmwareVersion,capability"
}
```

`readMask` is a protobuf FieldMask; its canonical JSON representation is
a comma-separated string, unlike the JavaScript message-constructor
representation `{paths: [...]}`.

The generated `Device` schema includes `id`, `name`, `type`, `status`,
`firmwareVersion`, `ipAddress`, and `capability`. `DeviceStatus` declares:

| Numeric value | JSON enum name | Meaning |
|---|---|---|
| 0 | `DEVICE_STATUS_UNSPECIFIED` | Not specified; not proof of idle |
| 1 | `DEVICE_STATUS_IDLE` | Idle |
| 2 | `DEVICE_STATUS_BUSY` | Busy; does not identify cutting versus printing |
| 3 | `DEVICE_STATUS_OFFLINE` | Offline |
| 4 | `DEVICE_STATUS_MAINTENANCE` | Maintenance; not necessarily a cleaning cycle |

Unknown enum values must remain unknown. Missing status is not idle.
Do not substitute Studio's connection-lifecycle state or its generic job
state for the C1's actual device status.

`POST /ucp.v1.DeviceService/GetDeviceCapability` accepts `deviceId` and an
optional FieldMask. It is authenticated on the observed C1. Generic UCP
schemas contain toolhead, inkjet, scanner, networking and job operations,
but their presence in Studio alone does not verify any C1 reading or its
units. Those require a populated capability response and hardware tests.
