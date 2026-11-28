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
An operator subsequently ran a cut and a print while read-only observers
recorded the device. The corresponding job-history records both reported
`JOB_SUCCEEDED`. During the print's recorded start-to-finish interval,
21 authenticated `GetDevice` responses still reported `DEVICE_STATUS_IDLE`.
The device-level status therefore does not establish whether a job is active
on this firmware. Authenticated job listing, pagination, status filtering
and completed-job lookup were checked against `JobServiceV2` below.
Live `JOB_RUNNING`/`JOB_PAUSED` responses and their displayed transitions,
power-cycle recovery and revoked authorization remain unverified on hardware.
The observers sent no cutting, printing, feeding, cleaning, calibration or
firmware-update commands. Credentials are omitted from retained captures.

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
Device status and job status are separate fields. An idle device-level
response alone cannot rule out an active job on the observed firmware;
read the job service rather than inferring activity from connection state.

`POST /ucp.v1.DeviceService/GetDeviceCapability` accepts `deviceId` and an
optional FieldMask. It is authenticated on the observed C1. Generic UCP
schemas contain toolhead, inkjet, scanner, networking and job operations,
but their presence in Studio alone does not verify any C1 reading or its
units. Those require a populated capability response and hardware tests.

## Job reads

Studio 1.11.3 defines `ucp.v1.JobServiceV2` separately from `DeviceService`.
Its facade exposes `listJobs({})` and `getJob({jobId: ...})`; the broker
also explicitly recommends polling the unary job read when a streaming
call cannot cross its Comlink boundary. These are job records, not a
reinterpretation of `Device.status`.

`POST /ucp.v1.JobServiceV2/ListJobs` uses authenticated Connect JSON:

```json
{"limit": 1, "offset": 0}
```

The observed C1 returned newest-created records first. Pagination and the
enum-valued `status` filter were checked with real history. For example,
this request returned a canceled record, not the latest succeeded job:

```json
{"status": "JOB_CANCELED", "limit": 1, "offset": 0}
```

The same request shape accepts the declared `JOB_RUNNING` and `JOB_PAUSED`
filters; both returned no records after the operator's jobs finished.
An empty result can be `{}`: protobuf JSON omits default-valued empty
`jobs` and zero `total`. The `deviceId` filter using the `ListDevices` routing
ID returned no matches even though the unfiltered read returned the jobs;
do not assume those identifiers are interchangeable.

`POST /ucp.v1.JobServiceV2/GetJob` takes a job's own identifier:

```json
{"jobId": "JOB_TEST_1"}
```

Observed completed-job subset, with the identifier replaced and private
plan/metadata omitted:

```json
{
  "jobId": "JOB_TEST_1",
  "status": "JOB_SUCCEEDED",
  "progress": 1
}
```

The real replies also included `createdAt`, `startedAt` and `finishedAt`.
Their timestamps allowed the print's job interval to be compared with the
device-level idle responses recorded during that same interval.

`JobStatusV2` declares `JOB_QUEUED`, `JOB_RUNNING`, `JOB_PAUSED`,
`JOB_SUCCEEDED`, `JOB_FAILED` and `JOB_CANCELED`, plus an unspecified value.
Their numeric values are respectively 1, 2, 3, 5, 6 and 7; 0 is unspecified
and 4 is unassigned in the inspected schema. They are not consecutive ordinals.
Old queued records can remain in history after newer jobs finish: one
such record was present on the tested C1. Do not treat any historical
queued record as proof of current activity. Unknown job status is not idle.
Queued history alone also does not prove that the controller is currently
armed and waiting for its start button; that needs a current-job binding.
Live running/paused transitions are schema-backed but were not retained
in the hardware capture; the retained jobs are completed records.

The service also declares mutating methods, but none were exercised by
these observations. Reading job state does not require submitting,
starting, pausing, resuming or canceling a job.
