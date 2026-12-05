# ShiftSec Collector

ShiftSec Collector is a planned Go agent for Ubuntu and Debian servers running Docker. ShiftSec will use its inventory to identify which running services a vulnerability affects.

## What the collector will report

[Contract 0.1.0](contract/0.1.0/README.md) defines two messages. Both carry
`schema_version` and the collector's version, OS, and architecture.

- **Heartbeat** — the send time and an optional, nullable last snapshot ID.
  The collector sends a heartbeat at startup and every 10 minutes.
- **Inventory snapshot** — the snapshot ID, collection time, trigger, host,
  containers, images, and completeness. The collector will send a snapshot at
  startup, every hour, and 30 seconds after the running container set changes.

An inventory snapshot contains the following fields.

- **Host** — hostname, OS ID, OS version ID and display name when available,
  optional kernel release and architecture, and installed packages.
- **Containers** — container ID and name, image reference and ID, start time,
  allowlisted OCI source, revision and version labels and Docker Compose
  project and service labels, ports, and network names. Each port carries a
  container port and protocol, with optional host IP and port.
- **Images** — image ID, repository tags and digests, SBOM status and optional
  tool, and image packages. Host and image package entries carry a name,
  version, and type, with optional architecture and package URL (`purl`).
- **Completeness** — status and issues. An issue carries a scope and reason,
  with optional subject and detail.

The inventory will exclude environment variables, secrets, application and database contents, logs, source code, and user files.

## Host inventory

Set `SHIFTSEC_HOST_ROOT` to the host filesystem mount when collecting from a
container. It defaults to `/`. The collector reads `etc/os-release`,
`proc/sys/kernel/osrelease`, and `var/lib/dpkg/status` under that root. The
hostname comes from the current UTS namespace. Use the host UTS namespace when
the container needs to report the host's hostname.

## Run the heartbeat collector

Set `SHIFTSEC_API_URL` to the platform base URL and provide a server token
through `SHIFTSEC_TOKEN_FILE` or `SHIFTSEC_TOKEN`. When set,
`SHIFTSEC_TOKEN_FILE` takes precedence. Use HTTPS for the platform URL and
reserve HTTP for local testing.

The collector makes outbound requests only. It retries transient delivery
failures with delays from 30 seconds up to 10 minutes. During an outage, one
heartbeat stays pending for retry and scheduled ticks can coalesce.

## Docker access

The collector will need access to the Docker daemon. When the daemon runs as root, that access grants root-equivalent privileges on the host. The collector's code will limit its use of Docker to read operations.

## Source and releases

You will be able to build the collector from this public repository and follow the installation instructions for your release. Each release will document the fields the collector sends and include the matching message schema, a sample heartbeat, and examples of complete and partial inventory snapshots. You can compare the schemas before upgrading to see which fields have changed.

GitHub Releases will provide the `.deb` package, its SHA-256 checksum, and release notes. You choose the version, verify the package against its checksum, and decide when to install it on your servers.
