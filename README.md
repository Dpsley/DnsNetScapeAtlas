# DnsNetScapeAtlas

DnsNetScapeAtlas is a read-only infrastructure-discovery agent for Linux and
Windows. A single Go binary inventories machines, routes, gateways, application
listeners, DNS views, websites, TLS certificates, virtual hosts, backends, and
explicit TCP endpoints. It exports bounded Prometheus metrics for aggregation
and ships two Grafana dashboards.

The same binary can run on servers, an administrator workstation, and an
external probe host. Every observation carries a `vantage` label, so Grafana can
show that a site is available from the corporate PC but not from the Internet,
or vice versa.

## Features

- Linux socket collection through `ss`; Windows socket collection through
  PowerShell NetTCPIP cmdlets.
- Hostname, IP, interface, CIDR, operating system, RAM, disk, and listener
  inventory.
- CPU model and logical CPUs, uptime/load, virtualization/container hints, and
  negotiated interface link speed.
- Optional bounded reverse-DNS resolution (off by default) and a daily JSON
  flow cache.
- Automatic private-subnet discovery without rewriting the agent configuration.
- Optional process-correlated multi-hop path inference.
- Agentless gateway discovery from Linux and Windows route tables.
- Gateway-aware routes: an observed connection can be shown as
  `source -> gateway -> target`.
- Stable automatic identity in the form `hostname@primary-ip`, so cloned or
  repeated hostnames remain separate assets.
- Direct A/AAAA/CNAME queries to multiple configured DNS servers, bypassing the
  operating-system resolver and the workstation's hosts file.
- Per-address HTTP/HTTPS GET probes with the original Host header and TLS SNI,
  bounded bodies, safe redirects, title/hash/header/TLS collection, and
  technology fingerprints.
- Apache/Nginx vhost and upstream discovery from bounded allowlisted files,
  plus local listener-to-systemd correlation.
- Optional pinned, allowlisted Prometheus vhost catalog that automatically
  distributes newly observed sites to workstation and external probe agents.
- Explicit-target-only TCP reachability probes; there is no subnet or port-range
  scanner.
- One-minute current-state metric pushes by default, with independently cached
  five-minute application discovery.
- Prometheus text metrics over HTTP, plus Network Inventory and Sites & DNS
  Grafana dashboards.
- Debian packages for `amd64` and `arm64`, and a Windows `amd64` ZIP package.

## Architecture

```text
server-local agents ----\
corp-pc agent -----------+--> HTTP metrics collector --> Prometheus --> Grafana
external probe agent ----/
       ^                                              |
       |---- pinned read-only vhost target catalog ---|

Each configured site:
vantage -> DNS resolver/view -> A/AAAA -> pinned HTTP(S) endpoint
                                     -> vhost -> backend -> host/service
```

The collector endpoint is configurable. Atlas does not require direct access to
Prometheus or Pushgateway.

## Build

```bash
go test ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o atlas .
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
  -config /opt/dnsnetscapeatlas/atlas-agent.json -print --no-state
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
  "metrics_interval_seconds": 60,
  "metrics_jitter_minutes": 1,
  "interval_seconds": 5,
  "reverse_dns": {
    "enabled": false,
    "timeout_milliseconds": 300,
    "success_ttl_seconds": 86400,
    "failure_ttl_seconds": 300,
    "max_lookups_per_cycle": 16
  },
  "discovery": {
    "enabled": true,
    "interval_seconds": 300,
    "vantage": "corp-pc",
    "dns_resolvers": [
      {
        "name": "corp-dns",
        "address": "192.168.100.23:53",
        "network": "udp"
      }
    ],
    "dns_names": [
      "portal.example.net",
      "database.example.net"
    ],
    "target_catalog": {
      "enabled": true,
      "prometheus_url": "https://prometheus.example.net",
      "address": "203.0.113.20",
      "allowed_domains": ["example.net"],
      "resolvers": ["corp-dns"],
      "timeout_milliseconds": 3000,
      "freshness_seconds": 900,
      "max_targets": 1024,
      "bearer_token_environment": "ATLAS_CATALOG_TOKEN"
    },
    "site_targets": [
      {
        "name": "portal",
        "url": "https://portal.example.net/",
        "resolvers": ["corp-dns"],
        "paths": ["/"]
      }
    ],
    "tcp_targets": [
      {
        "name": "portal-https",
        "host": "portal.example.net",
        "port": 443,
        "resolvers": ["corp-dns"]
      }
    ],
    "auto_vhost_discovery": false,
    "paths": ["/"],
    "vhost_config_globs": [],
    "dns_timeout_milliseconds": 1500,
    "http_timeout_milliseconds": 5000,
    "tcp_timeout_milliseconds": 1500,
    "max_concurrency": 8,
    "max_body_bytes": 262144,
    "max_dns_names": 1024,
    "max_addresses_per_name": 8,
    "max_dns_jobs": 512,
    "max_site_probe_jobs": 512,
    "max_tcp_probe_jobs": 1024,
    "max_redirects": 3,
    "max_vhost_files": 128,
    "max_vhost_config_bytes_per_file": 2097152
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

Empty `host_id` creates a stable automatic ID from the operating-system hostname
and the primary interface selected by the lowest-metric default route, for
example `at-core-ag-01@192.168.100.42`. Empty `host_name` enables reverse-DNS
display-name discovery only when the separate `reverse_dns` option is
explicitly enabled; otherwise the operating-system hostname is used. `host_id`
is the asset key; `host_name` is only a label and may repeat.

`networks.company-public` identifies managed public CIDRs. Every agent suppresses
flow records in either direction for unmanaged public peers. Private-network
traffic is retained. An external address is managed only when it is inside
`networks.company-public` or explicitly listed in `known_hosts`.

The agent uses discovered private subnets at runtime and never rewrites the JSON
configuration. Set `auto_discover_local_subnets` to `false` when subnets must be
managed manually.

Use `known_hosts` to name NAT addresses and to retain external peers known to run
Atlas. Agents cannot discover the fleet-wide external-IP registry by themselves,
so external Atlas addresses outside `company-public` must be listed here.

Automatic pushes are clamped to a minimum of 60 seconds. The initial push uses a
stable per-host slot and the schedule survives restarts through the state file.
The heavier discovery pass has its own `discovery.interval_seconds` and is
cached in state between network snapshots. A normalized configuration
fingerprint invalidates that cache immediately when DNS names, resolvers,
targets, paths, policies, or vhost settings change.

### DNS, sites, vhosts, and vantage points

Discovery is disabled in the packaged default configuration so an upgrade
cannot begin contacting new endpoints unexpectedly. Enable it deliberately on
the machines that should act as probe points.

`dns_resolvers` is a list of named DNS views. Each `address` must be a numeric
IPv4 or IPv6 address with an optional port. Atlas sends DNS wire queries directly
to it; it does not call `net.DefaultResolver`, `getaddrinfo`, or read a hosts
file. UDP is the default, with TCP fallback for a truncated reply; set
`network: "tcp"` to require DNS over TCP.

The older top-level `reverse_dns` feature names arbitrary flow peers through the
operating-system resolver and is separate from application discovery. It is off
in generated and packaged configurations. Keep it disabled on the workstation
so neither its hosts file nor operating-system resolver contributes names to
the topology.

Use `dns_names` for explicit non-web names or to import a zone inventory from
your DNS/IPAM source. Atlas does not attempt AXFR or guess subdomains. Web names
from `site_targets`, TCP names from `tcp_targets`, and names found in local
vhosts are added automatically. `max_dns_names` bounds the explicit list
(default 1024, hard maximum 10000).

`target_catalog` closes the cross-vantage discovery loop. When enabled, an
agent sends a bounded read-only Prometheus instant query for fresh
`vhost_info`, converts each allowed domain/listen/TLS tuple into a site target,
then resolves and probes that target from its own DNS view. A vhost first
observed on any server can therefore appear automatically on `corp-pc` and
`external` without copying a static target matrix to both machines.

The catalog is fail-closed: it requires a numeric pinned Prometheus address,
does not use the workstation resolver or hosts file for that connection,
disables redirects and proxies, limits the response to 4 MiB and the configured
`max_targets`, and refuses domains outside `allowed_domains`. The fixed query
uses only fresh `vhost_info` plus snapshot timestamps, never `site_probe_info`,
so probe results cannot feed back into new targets. Put the optional read-only
bearer token in the environment named by `bearer_token_environment`, not in
JSON. Optional catalog-level `allow_cidrs`, `deny_cidrs`, and
`allow_special_addresses` are copied to every derived target before DNS answers
can become active probes.

Global `max_dns_jobs`, `max_site_probe_jobs`, and `max_tcp_probe_jobs` limits
bound the resolver × address × path workload after deterministic sorting.
Explicit checks are retained before local-vhost and Prometheus-catalog site
targets, so catalog growth cannot starve operator-defined targets. Limit events
are recorded in the JSON snapshot. Stable `discovery_jobs_scheduled`,
`discovery_job_limit`, and `discovery_job_limit_reached` metrics show how many
DNS/site/TCP jobs were actually queued. Catalog
enabled/up/accepted-target-count/truncation and job-cap pressure are visible
together in the Sites & DNS dashboard.

For every `site_target`, Atlas:

1. queries every selected resolver for CNAME, A, and AAAA, using an independent
   timeout for each record type and accepting addresses only from the requested
   CNAME chain in the answer section;
2. creates one probe per returned address, bounded by
   `max_addresses_per_name`;
3. connects to that exact IP while preserving the domain in HTTP Host and TLS
   SNI;
4. performs only a GET, removes query strings/credentials/cookies, permits only
   same-host same-endpoint redirects (plus the canonical HTTP/80 to HTTPS/443
   upgrade), and limits response bytes;
5. exports status, latency, title, selected headers, body SHA-256, technology
   hints, certificate subject/issuer/expiry, and verification state.

This models sites as many-to-many relationships instead of assigning one server
to one domain. Split DNS, several A/AAAA records, reverse proxies, and multiple
backends remain visible as separate observations.

DNS answers that are unspecified, loopback, link-local, or multicast are
rejected as active HTTP/TCP destinations by default. Private RFC1918/ULA
addresses remain valid because internal services are a primary use case.
Per-target `allow_cidrs` can restrict DNS-derived destinations, `deny_cidrs`
always rejects matching addresses, and `allow_special_addresses` explicitly
permits special ranges. A literal entry in `addresses` is itself an explicit
pin/allowlist, which is how local vhost probes safely use loopback.

`tcp_targets` accepts individual host/port pairs only. Atlas intentionally has
no CIDR expansion or port-range scan. Use it to document whether a precise
service is reachable from `corp-pc`, `server-local`, or `external`.

On an Apache/Nginx server, enable local configuration discovery:

```json
{
  "discovery": {
    "enabled": true,
    "vantage": "server-local",
    "auto_vhost_discovery": true,
    "vhost_config_globs": [
      "/etc/nginx/sites-enabled/*",
      "/etc/nginx/conf.d/*.conf",
      "/etc/apache2/sites-enabled/*",
      "/etc/httpd/conf.d/*.conf"
    ]
  }
}
```

Only files matched by those explicit globs are read, subject to file-count and
per-file byte limits. Atlas records server names, listen bindings, document
roots, and proxy/upstream destinations; it never writes application
configuration. Routine operating-system daemons are omitted from
`application_service_info`; their open ports remain visible in `listener_info`.

To determine external availability, run another agent from a genuinely external
network with `vantage: "external"` and either the same explicit `site_targets`
or the same read-only `target_catalog`. A corporate agent cannot infer Internet
reachability from an internal result.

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
6. Keep `auto_discover_local_subnets: true` to use each host's private networks
   at runtime. Set it to `false` and fill `local_subnets` when the allowed
   internal networks must be controlled centrally.
7. Give every probe location a stable `discovery.vantage`. Use the same site
   target names across locations so Grafana can compare them.

After changing the Debian configuration, validate and restart the service:

```bash
sudo /opt/dnsnetscapeatlas/atlas collect -config /opt/dnsnetscapeatlas/atlas-agent.json -print --no-state
sudo systemctl restart dnsnetscapeatlas.service
```

## Run

```bash
./atlas collect -print --no-state
./atlas collect -send
./atlas run
```

`collect -send` is the manual full-snapshot path. It sends host inventory,
interfaces, listeners, gateways, flows, inferred paths, and a freshly collected
discovery snapshot immediately without changing the automatic schedule.
`collect -print --no-state` is the strict one-shot audit path: it neither reads
nor writes the state file and can run while the service owns the state lock.
Normal `collect` and `run` use an inter-process lock so two writers cannot lose
flow, schedule, or discovery-cache updates. The lock file contains diagnostic
owner metadata (PID, operation, version, start time, config, and state path),
but only the operating-system lock is authoritative. A leftover `.lock` file
without a live owner does not block startup and must not be deleted as a
recovery procedure.

The Debian package already runs one `atlas run` instance through systemd. Use
the service instead of starting a second writer:

```bash
sudo systemctl status dnsnetscapeatlas.service --no-pager
sudo systemctl restart dnsnetscapeatlas.service
```

For a parallel inspection while the service is active, use `collect --no-state`.
To run a stateful foreground instance intentionally, first stop the unit and
wait until it is inactive. A lock conflict exits with code 73, which prevents
systemd from entering a restart loop while a separately started writer owns the
state.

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
- `host_system_info`, `host_hardware_info`, CPU, uptime/load, memory, and disk
  metrics.
- `network_interface_link_info` and negotiated interface speed.
- `listener_info` and flow metrics.
- `inferred_path_*` metrics for process-correlated paths.
- `dns_answer_info`, with resolver, vantage, CNAME, record type, and resolved IP.
- `site_probe_info`, separate `site_probe_reachable` and
  `site_probe_success`, status, duration, bounded body, content-change, and TLS
  metrics.
- `target_catalog_*` health, accepted-target count, truncation, and attempt time.
- `discovery_jobs_scheduled`, `discovery_job_limit`, and
  `discovery_job_limit_reached` by bounded `dns`, `site`, or `tcp` kind.
- `vhost_info`, `application_service_info`, and explicit `tcp_probe_*` metrics.

Start validation with:

```promql
dnsnetscapeatlas_agent_info
dnsnetscapeatlas_gateway_info
dnsnetscapeatlas_listener_info
dnsnetscapeatlas_flow_active_connections
dnsnetscapeatlas_site_probe_success
dnsnetscapeatlas_site_probe_reachable
dnsnetscapeatlas_site_content_changes_total
dnsnetscapeatlas_target_catalog_up
dnsnetscapeatlas_target_catalog_limit_reached
dnsnetscapeatlas_discovery_jobs_scheduled
dnsnetscapeatlas_discovery_job_limit_reached
dnsnetscapeatlas_dns_answer_info
dnsnetscapeatlas_tcp_probe_success
time() - dnsnetscapeatlas_snapshot_timestamp_seconds
```

Raw error strings, response bodies, credentials, cookies, URL query values,
titles, and content hashes are never exported as metric labels. Atlas emits a
bounded `error_class` on the info family. Dynamic numeric families use only the
stable host ID and configured endpoint identity. Exact title and SHA-256 remain
in the bounded JSON discovery snapshot. Successful empty responses use the
SHA-256 of an empty body. A separate bounded 30-day state map retains each
endpoint's last successful hash and change counter through transient DNS,
catalog, or HTTP failures. The baseline also records the bounded-body capture
fingerprint, so changing `max_body_bytes` or redirect policy establishes a new
baseline instead of reporting a false page change. Prometheus receives stable
`site_content_changed`, change counter/timestamp, body-size, and truncation
metrics instead.

## Grafana dashboards

Import both dashboards and select the same Prometheus datasource:

- `grafana/dnsnetscapeatlas-dashboard.json` — machines, parameters, listening
  ports, gateways, observed traffic, and inferred routing.
- `grafana/dnsnetscapeatlas-sites-dashboard.json` — site health by vantage,
  split-DNS answers, TLS, vhosts/backends, TCP reachability, catalog status, and
  application services.

The maps require Grafana 11+ and the Business Charts plugin:

```bash
sudo grafana cli plugins install volkovlabs-echarts-panel
sudo systemctl restart grafana-server
```

The Infrastructure routing and workstation access map is deliberately limited
to company infrastructure and reads from left to right:

1. The workstation/probe vantage.
2. Confirmed company public addresses and published service entry points.
3. Observed agentless gateways.
4. Managed servers, grouped by CIDR without background zone overlays.

Set the workstation agent's `discovery.vantage` to a stable name containing
`pc`, `workstation`, `desktop`, or `client`; `corp-pc` is the recommended value.
This is an explicit metric label, not a hostname heuristic. DNS and HTTP probes
continue to bypass the workstation hosts file.

The map overlays read-only `site_probe_reachable` and `tcp_probe_success`
evidence from that vantage. A configured probe's resolved public address is a
monitored company-service entry point; arbitrary external socket peers and
DNS-unresolved names are never materialized as topology nodes. Green means the
endpoint was reached, red dashed means the probe did not confirm access, and
amber means the pair contains both successful and failed endpoint/port results.
A red line does not claim that the whole machine is down. Route evidence is dated by the vantage's
`discovery_timestamp_seconds`: observations below 10 minutes old remain
current for the default five-minute discovery cycle; older or undated evidence
is grey and dotted instead of being presented as a current access result.
Agent-card freshness remains available in the host tooltip from the snapshot
timestamp. It is not rendered as another colored point on the topology.

Public addresses are accepted from the authoritative `company_public` metric,
from a global address on a non-virtual interface of a managed non-workstation
host, or from an explicitly configured HTTP/TCP target. VPN/tunnel addresses
are excluded from automatic public-address classification. Gateway-to-public
links require concrete flow/probe evidence or a managed public interface whose
observer and default-route interface match that gateway. If the mapping is not
known, the route stops at the gateway; the renderer never invents a direct
gateway-to-Internet edge.

CIDR remains an attribute, color accent, tooltip field, and deterministic
layout group. It is not rendered as a large background node. The map emits at
most one line for each pair of company objects and shows direction, aggregated
traffic, and probe evidence only on hover. Arrowheads and inferred-path queries
are intentionally omitted from the overview to keep large installations fast.

Hovering a host displays OS, memory, disks, interfaces, and listeners. Hovering
a line displays the available direction, route, traffic, and probe evidence in addition to
protocol, port, processes, traffic, and the selected gateway. Hovering a server
card highlights every observed route that originated from it, including all
segments after the gateway, and reveals the final external IP labels. The
overview arranges unmanaged external endpoints in a compact multi-row grid; use
the mouse wheel to zoom and drag the map to pan.
Every discovered endpoint remains available on the map. Dashed topology links
show subnet placement learned from route tables even when the gateway itself
cannot run Atlas.

Agent nodes use `host_id` as their unique key and `host_name` as their display
label. Repeated hostnames therefore remain separate nodes. If an old record only
contains the generic `private` subnet value and no matching route CIDR exists,
the map uses the endpoint's IPv4 `/24` as a visual grouping fallback.

For retained flow records created before gateway labels were available, the map
falls back to `gateway_info` using the source or destination CIDR. When the
selected data contains exactly one company external address, Atlas displays
Internet traffic as `server -> gateway -> company external -> Internet`.

The Sites & DNS topology is deliberately many-to-many:

```text
probe host/vantage -> site -> domain -> CNAME -> A/AAAA IP
                                            \-> local vhost -> backend
probe host/vantage ----------------------------> explicit TCP endpoint
server ----------------------------------------> application service
```

DNS-to-vhost links are correlations by domain and are shown as such; they are
not treated as proof that a DNS address owns a backend. Tables below the map
retain the resolver and vantage evidence used for each observation.

`grafana/network-map.js` and `grafana/site-map.js` are the readable source for
the Business Charts panel code. Run `node grafana/network-map.test.js` and
`node grafana/site-map.test.js` after dashboard edits.

## Read-only and safety boundaries

The collector is designed not to alter the systems it observes:

- DNS uses read-only wire queries to configured resolvers.
- The optional target catalog performs one bounded GET against the pinned
  Prometheus query API; it never writes Prometheus or agent configuration.
- Website collection uses GET only; it never submits forms, authenticates, or
  sends configured cookies.
- TCP collection performs a connect only to exact configured host/port targets.
- Vhost, `/proc`, route, socket, operating-system, and hardware sources are read
  only.
- Automatic subnet discovery modifies only the in-memory compiled
  configuration.
- No active bandwidth test is performed. `speed_bps` is the negotiated NIC
  speed, while flow bit rates are passive socket observations.

The agent does write its own bounded JSON state and sends metrics to the
configured collector. Discovery is off by default. Installing/restarting the
agent or changing its JSON/service configuration remains an operator action and
is outside the collector itself.

## Upgrade

On Debian or Ubuntu, run as root:

```bash
sudo atlas upgrade
```

The command checks the installed `dpkg` package, `/opt` binary, config, and unit
independently from the version of the CLI that invoked it. When installation is
missing or mismatched, it downloads the latest matching package and checksum,
verifies package metadata and SHA-256, preserves existing conffiles, restores a
missing conffile, and installs it. It then runs `systemctl daemon-reload`,
enables and restarts the single packaged service, and verifies twice that the
same active non-zero MainPID and systemd InvocationID hold the real OS state
lock with the expected release version. This service reconciliation also runs
when the latest version is already installed, so `atlas upgrade` can repair a
disabled or stopped unit without replacing a healthy package.

An unrelated manual writer is never killed and its lock is never removed; the
upgrade reports its owner metadata and the failed service status instead. Use
`--force` to reinstall the current version or `--no-restart` to explicitly skip
service reconciliation and verification.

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
- A GET can never prove that an application is functionally healthy beyond the
  collected endpoint response.
- Cross-host redirects are intentionally reported as blocked rather than
  followed; configure the destination as its own target.
- Technology detection is evidence-based fingerprinting, not a package
  inventory.
- External availability requires an agent outside the corporate network.
- Automatic catalog propagation starts from fresh Apache/Nginx `vhost_info`;
  services without such evidence still need an explicit target or DNS/IPAM
  import.
- Link speed is not Internet throughput; Atlas intentionally does not run an
  active speed test.
- Gateway data is the next hop selected by the observing host; it is not a proof
  of an ingress path between hosts without an agent.

## References

- [Prometheus text exposition format](https://prometheus.io/docs/instrumenting/exposition_formats/)
- [Prometheus Pushgateway guidance](https://prometheus.io/docs/practices/pushing/)
- [Pushgateway API](https://github.com/prometheus/pushgateway#api)
- [Linux ss](https://man7.org/linux/man-pages/man8/ss.8.html)
