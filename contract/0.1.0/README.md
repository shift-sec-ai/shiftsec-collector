# Collector contract 0.1.0

The schemas and examples come from `shift-sec-ai/shiftsec-spec` at tag
`contract-v0.1.0`, commit `440533d57c70c4707ccec9138bf4661d32a7c5e6`.
The schemas use JSON Schema Draft 2020-12 with format checks. Collectors send
RFC 3339 timestamps in UTC.

## Transport

| Message | Request | Body limit |
| --- | --- | --- |
| Heartbeat | `POST /api/collector/heartbeat` | 64 KiB |
| Inventory snapshot | `POST /api/collector/inventory` | 16 MiB |

The collector makes outbound HTTPS requests. Local test environments may use
HTTP. Requests carry uncompressed UTF-8 JSON with
`Content-Type: application/json` and an `Authorization: Bearer <server token>`
header. The platform identifies the server and customer from the registration
token.

The platform returns an empty `202` response for accepted messages. Repeating
a snapshot ID for the same server also returns `202` without changing the stored
snapshot. Retry network errors, `429`, and `5xx` with increasing delays from
30 seconds to 10 minutes and reuse the snapshot ID. Log `400` (invalid payload
or unsupported version), `401` (missing or unknown token), and `413` (oversized
body) without retrying. The platform records last contact from its own clock
when it receives either message.

## Frequency

- Send a heartbeat at startup and every 10 minutes.
- Send an inventory snapshot at startup (`startup`), every hour (`scheduled`),
  and 30 seconds after the set of running containers changes
  (`containers_changed`).

## Completeness

A `complete` snapshot has an empty `issues` array. A `partial` snapshot has at
least one issue. The platform accepts partial snapshots and displays their
status and reasons.

- If Docker is unavailable, send empty `containers` and `images` arrays and
  report `containers` / `docker_unavailable`.
- If reading `/etc/os-release` fails, report `host_os`. If reading the dpkg
  inventory fails, report `host_packages` and send an empty host package list.
- If image package discovery fails, set the image's `sbom.status` to `failed`,
  send an empty image package list, and report `image_packages` with the image ID
  as the issue subject.
