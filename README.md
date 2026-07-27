# DnsNetScapeAtlas

DnsNetScapeAtlas is a lightweight network-inventory and Prometheus metrics
agent for Linux and Windows hosts. It is a single Go binary with local JSON
state; it does not require a database.

The agent discovers host identity and interfaces, observes listening services and
network connections, and sends Prometheus text-format metrics to an HTTP
collector. The repository includes a Grafana Network Map dashboard based on
Business Charts.

## Features

- Linux socket collection through `ss`; Windows socket collection through
  PowerShell NetTCPIP cmdlets.
- Hostname, IP, interface, CIDR, operating system, RAM, disk, and listener
  inventory.
- Bounded reverse-DNS resolution and a daily JSON flow cache.
- Automatic private-subnet discovery.
- Optional process-correlated multi-hop path inference.
- Agentless gateway discovery from Linux and Windows route tables.
- Gateway-aware routes: an observed connection can be shown as
  `source -> gateway -> target`.
- Hourly automatic metric pushes distributed across a stable random minute
  window per agent.
- Prometheus text metrics over HTTP, plus a ready-to-import Grafana dashboard.
- Debian packages for `amd64` and `arm64`, and a Windows `amd64` ZIP package.

## Architecture

```text
Atlas agent on each host
        |
        | POST Prometheus text + service query parameter
        v
HTTP metrics collector
        |
        v
Prometheus-compatible storage
        |
        v
Grafana
```

The collector endpoint is configurable. Atlas does not require direct access to
Prometheus or Pushgateway.

## Build

```bash
go test atlas.go atlas_test.go
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o atlas atlas.go
```

Linux collection requires `iproute2`. Run the agent as root when process names
for sockets owned by other users are required.

Each push to `main` creates a GitHub release with Debian packages, a Windows ZIP,
the Grafana dashboard JSON, and `SHA256SUMS`.

## Install on Debian or Ubuntu

```bash
sudo apt install ./dnsnetscapeatlas_<version>_amd64.deb
sudo editor /opt/dnsnetscapeatlas/atlas-agent.json
sudo /opt/dnsnetscapeatlas/atlas collect \
  -config /opt/dnsnetscapeatlas/atlas-agent.json -print
sudo systemctl enable --now dnsnetscapeatlas.service
```

The package preserves `/opt/dnsnetscapeatlas/atlas-agent.json` and
`/etc/default/dnsnetscapeatlas` during upgrades.

## Install on Windows

Extract `dnsnetscapeatlas_<version>_windows_amd64.zip`, edit
`atlas-agent.json`, then run the following from an elevated PowerShell session:

```powershell
.\install-agent.ps1
```

The installer creates the `DnsNetScapeAtlas` Scheduled Task, running as
`LocalSystem` at system startup. Run `uninstall-agent.ps1` to remove the task
while preserving the installation directory and state.

The Windows installer validates `metrics_url` before making changes. A new
installation copies the files to
`C:\Program Files\DnsNetScapeAtlas`; an upgrade preserves the configuration
already stored there.

## Configuration

Generate a starting configuration with:

```bash
./atlas sample-config > atlas-agent.json
```

Use project-specific endpoints, credentials, IPs, and CIDRs. The following is a
safe illustrative configuration. `203.0.113.0/24` is reserved for documentation
and must be replaced before use.

```json
{
  "host_id": "",
  "host_name": "",
  "zone": "auto",
  "auto_discover_local_subnets": true,
  "local_subnets": [],
  "metrics_url": "https://metrics.example.net/push-metrics",
  "metrics_service": "",
  "metrics_auth_token": "",
  "metrics_interval_seconds": 3600,
  "metrics_jitter_minutes": 60,
  "interval_seconds": 5,
  "reverse_dns": {
    "enabled": true,
    "timeout_milliseconds": 300,
    "success_ttl_seconds": 86400,
    "failure_ttl_seconds": 300,
    "max_lookups_per_cycle": 16
  },
  "flow_filter": {
    "mode": "peer",
    "include_cidr": ["10.42.0.0/16", "203.0.113.0/24"],
    "exclude_cidr": ["127.0.0.0/8"],
    "skip_loopback": true
  },
  "networks": {
    "company-public": ["203.0.113.0/24"],
    "private": ["10.42.0.0/16"]
  },
  "known_hosts": []
}
```

Empty `host_id` and `host_name` enable automatic host identity. An explicit
`host_name` takes precedence over reverse DNS.

`networks.company-public` identifies managed public CIDRs. Every agent suppresses
flow records in either direction for unmanaged public peers. Private-network
traffic is retained. An external address is managed only when it is inside
`networks.company-public` or explicitly listed in `known_hosts`.

The agent persists discovered private subnets in `local_subnets`. Set
`auto_discover_local_subnets` to `false` when subnets must be managed manually.

Use `known_hosts` to name NAT addresses and to retain external peers known to run
Atlas. Agents cannot discover the fleet-wide external-IP registry by themselves,
so external Atlas addresses outside `company-public` must be listed here.

Automatic pushes are never attempted more often than once per hour. Each host
gets a stable minute inside `metrics_jitter_minutes`, which spreads fleet
traffic across the hour and survives agent restarts through the state file.
Values of `metrics_interval_seconds` below `3600` are clamped to `3600`.

### Configure an installation

1. Set `metrics_url` to the HTTPS endpoint of the metrics collector. The
   endpoint must accept Prometheus text metrics and a `service` query parameter.
2. Leave `metrics_service` empty to use the generated value
   `dnsnetscapeatlas-<host_id>`, or set a stable unique service name yourself.
3. Store a bearer token outside JSON and source control through
   `ATLAS_METRICS_TOKEN` (on Debian: `/etc/default/dnsnetscapeatlas`).
4. Use `flow_filter.mode: "all"` to collect all non-excluded connections. Use
   `"peer"` when only peer addresses inside `include_cidr` or `networks` should
   be collected. The `peer`, `remote`, and `either` modes require at least one
   included CIDR.
5. Add every managed public address or CIDR to `networks.company-public`.
   Add external Atlas peers outside those CIDRs to `known_hosts`. This suppresses
   irrelevant outbound Internet connections while retaining managed endpoints.
6. Keep `auto_discover_local_subnets: true` to let each host persist its private
   networks in `local_subnets`. Set it to `false` and fill `local_subnets` when
   the allowed internal networks must be controlled centrally.

After changing the Debian configuration, validate and restart the service:

```bash
sudo /opt/dnsnetscapeatlas/atlas collect -config /opt/dnsnetscapeatlas/atlas-agent.json -print
sudo systemctl restart dnsnetscapeatlas.service
```

## Run

```bash
./atlas collect -print
./atlas collect -send
./atlas run
```

`collect -send` is the manual full-snapshot path. It sends host inventory,
interfaces, listeners, gateways, flows, and inferred paths immediately without
changing the automatic hourly schedule.

Provide the optional bearer token through an environment variable instead of
shell history or source control:

```bash
export ATLAS_METRICS_TOKEN='replace-with-a-secret-from-your-secret-store'
./atlas run
```

## Metrics

All metric names use the `dnsnetscapeatlas_` prefix. Main families include:

- `agent_info`, `host_ip_info`, and `snapshot_timestamp_seconds`.
- `network_interface_info` and `network_interface_address_info`.
- `gateway_info`, populated from each agent's local route table.
- `host_system_info`, memory, and disk metrics.
- `listener_info` and flow metrics.
- `inferred_path_*` metrics for process-correlated paths.

Start validation with:

```promql
dnsnetscapeatlas_agent_info
dnsnetscapeatlas_gateway_info
dnsnetscapeatlas_listener_info
dnsnetscapeatlas_flow_active_connections
time() - dnsnetscapeatlas_snapshot_timestamp_seconds
```

## Grafana Dashboard

Import `grafana/dnsnetscapeatlas-dashboard.json` and select a Prometheus
datasource. The map requires Grafana 10+ and the Business Charts plugin:

```bash
sudo grafana cli plugins install volkovlabs-echarts-panel
sudo systemctl restart grafana-server
```

The map uses stable fixed coordinates and organizes nodes into four vertical
tiers:

1. Unknown external endpoints in red.
2. External endpoints with an agent in yellow.
3. Managed company external addresses in green.
4. Agentless gateways as blue diamonds inside the compact local-subnet grid.
   Each attached or routed CIDR remains a separate cyan-shaded group, connected
   to its gateway with a faint dashed topology link.

Hovering a host displays OS, memory, disks, interfaces, and listeners. Hovering
an arrow displays the complete route to its final address in addition to
protocol, port, processes, traffic, and the selected gateway. Hovering a cyan
node highlights every observed route that originated from it, including all
segments after the gateway, and reveals the final external IP labels. The
overview arranges unmanaged external endpoints in a compact multi-row grid; use
the mouse wheel to zoom and drag the map to pan.
Every discovered endpoint remains available on the map. Dashed topology links
show subnet placement learned from route tables even when the gateway itself
cannot run Atlas.

Agent nodes use the locally configured `host.id` as their visible name. The
reverse-DNS `host.name` remains available in the tooltip. If an old record only
contains the generic `private` subnet value and no matching route CIDR exists,
the map uses the endpoint's IPv4 `/24` as a visual grouping fallback.

For retained flow records created before gateway labels were available, the map
falls back to `gateway_info` using the source or destination CIDR. When the
selected data contains exactly one company external address, Atlas displays
Internet traffic as `server -> gateway -> company external -> Internet`.

## Upgrade

On Debian or Ubuntu, run as root:

```bash
sudo atlas upgrade
```

The command downloads the latest matching package and checksum, verifies package
metadata and SHA-256, preserves conffiles, installs the package, and restarts the
service. Use `--force` to reinstall the current version or `--no-restart` to
defer service restart.

For private GitHub releases, provide a read-only token only through the
environment:

```bash
sudo env ATLAS_GITHUB_TOKEN='github_pat_...' atlas upgrade
```

Windows upgrades use a newer release ZIP followed by another execution of
`install-agent.ps1`.

## Limitations

- Socket polling can miss connections that open and close between intervals.
- UDP traffic rates can be unavailable.
- NAT, proxies, and CDNs can hide the original client address.
- Gateway data is the next hop selected by the observing host; it is not a proof
  of an ingress path between hosts without an agent.

## References

- [Prometheus text exposition format](https://prometheus.io/docs/instrumenting/exposition_formats/)
- [Prometheus Pushgateway guidance](https://prometheus.io/docs/practices/pushing/)
- [Pushgateway API](https://github.com/prometheus/pushgateway#api)
- [Linux ss](https://man7.org/linux/man-pages/man8/ss.8.html)
