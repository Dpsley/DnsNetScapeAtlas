const fs = require("fs");
const path = require("path");

const dashboardPath = path.join(__dirname, "dnsnetscapeatlas-dashboard.json");
const mapPath = path.join(__dirname, "network-map.js");
const sitesDashboardPath = path.join(__dirname, "dnsnetscapeatlas-sites-dashboard.json");
const siteMapPath = path.join(__dirname, "site-map.js");
const dashboard = JSON.parse(fs.readFileSync(dashboardPath, "utf8"));
const panel = dashboard.panels.find((candidate) => candidate.id === 5);

function normalizeNewlines(value) {
  return value.replace(/\r\n?/g, "\n");
}

if (!panel) {
  throw new Error("Network map panel (id=5) was not found");
}

const datasource = panel.targets[0]?.datasource ?? {
  type: "prometheus",
  uid: "${datasource}",
};

function target(refId, expr) {
  return {
    datasource,
    editorMode: "code",
    exemplar: false,
    expr,
    format: "table",
    instant: true,
    legendFormat: "__auto",
    range: false,
    refId,
  };
}

const flowLabels = "observer, observer_name, source_id, source_host, source_ip, source_company_public, source_local, source_zone, source_subnet, source_process, target_id, target_host, target_ip, target_company_public, target_local, target_zone, target_subnet, target_process, protocol, target_port, gateway_host, gateway_ip, gateway_zone, gateway_subnet, gateway_interface";
const pathLabels = "observer, observer_name, path_id, source_id, source_host, source_ip, source_zone, source_subnet, via_id, via_host, via_ingress_ip, via_egress_ip, via_zone, via_subnet, target_id, target_host, target_ip, target_zone, target_subnet, process, confidence, ingress_protocol, ingress_port, egress_protocol, egress_port";
const hostFilter = '{host=~"${host:pipe}"}';
const observerFilter = '{observer=~"${host:pipe}"}';
const flowFilter = '{observer=~"${host:pipe}",protocol=~"${protocol:regex}"}';
const pathFilter = '{observer=~"${host:pipe}",ingress_protocol=~"${protocol:regex}",egress_protocol=~"${protocol:regex}"}';
const workstationFilter = '{host=~"${host:pipe}",vantage=~"(?i).*(pc|workstation|desktop|client).*"}';
const recentPaths = `(time() - max by (observer, path_id) (dnsnetscapeatlas_inferred_path_last_seen_timestamp_seconds${pathFilter})) < 3600`;

panel.title = "Infrastructure routing and workstation access";
panel.description = "Documentation-style routing map: workstation vantage and Internet entry points → public edge → gateways → CIDR network zones → servers. Green/red/amber routes are read-only HTTP/TCP probe evidence from a workstation vantage; a failed probe means access was not confirmed for that endpoint, not that the whole server is down. Stable IDs remain identities and display host names may repeat.";
const previousMapBottom = Number(panel.gridPos?.y ?? 3) + Number(panel.gridPos?.h ?? 16);
const desiredMapHeight = 24;
const mapHeightDelta = Math.max(0, desiredMapHeight - Number(panel.gridPos?.h ?? 0));
panel.gridPos = { ...(panel.gridPos ?? {}), h: desiredMapHeight, w: 24, x: 0 };
if (mapHeightDelta > 0) {
  for (const dashboardPanel of dashboard.panels ?? []) {
    if (dashboardPanel.id !== panel.id && Number(dashboardPanel.gridPos?.y) >= previousMapBottom) {
      dashboardPanel.gridPos.y += mapHeightDelta;
    }
  }
}
panel.options.getOption = normalizeNewlines(fs.readFileSync(mapPath, "utf8")).trimEnd();
panel.targets = [
  target("A", `max by (${flowLabels}) (dnsnetscapeatlas_flow_active_connections${flowFilter})`),
  target("B", `max by (${flowLabels}) (dnsnetscapeatlas_flow_transmit_bits_per_second${flowFilter})`),
  target("C", `max by (ip, host, host_name, zone, interface, cidr, subnet, company_public) (dnsnetscapeatlas_host_ip_info${hostFilter})`),
  target("D", `max by (host, host_name, os_name, os_version, kernel, architecture) (dnsnetscapeatlas_host_system_info${hostFilter})`),
  target("E", `max by (host, host_name) (dnsnetscapeatlas_host_memory_total_bytes${hostFilter})`),
  target("F", `max by (host, host_name) (dnsnetscapeatlas_host_memory_available_bytes${hostFilter})`),
  target("G", `max by (host, host_name, device, mount_point, filesystem) (dnsnetscapeatlas_host_disk_total_bytes${hostFilter})`),
  target("H", `max by (host, host_name, device, mount_point, filesystem) (dnsnetscapeatlas_host_disk_available_bytes${hostFilter})`),
  target("I", `max by (host, host_name, interface, mac_address, mtu, flags) (dnsnetscapeatlas_network_interface_info${hostFilter})`),
  target("J", `max by (host, host_name, bind_ip, port, process, protocol) (dnsnetscapeatlas_listener_info${hostFilter})`),
  target("K", `max by (${pathLabels}) (dnsnetscapeatlas_inferred_path_active_connections${pathFilter}) and on (observer, path_id) (${recentPaths})`),
  target("L", `max by (${pathLabels}) (dnsnetscapeatlas_inferred_path_transmit_bits_per_second${pathFilter}) and on (observer, path_id) (${recentPaths})`),
  target("M", `max by (observer, observer_name, gateway_host, gateway_ip, gateway_zone, gateway_subnet, gateway_interface, destination_subnet, route_metric) (dnsnetscapeatlas_gateway_info${observerFilter})`),
  target("N", `max by (host, host_id, host_name, zone) (dnsnetscapeatlas_agent_info${hostFilter})`),
  target("O", `max by (host, host_name, cpu_model, virtualization, container) (dnsnetscapeatlas_host_hardware_info${hostFilter})`),
  target("P", `max by (host, host_name) (dnsnetscapeatlas_host_logical_cpus${hostFilter})`),
  target("Q", `max by (host, host_name) (dnsnetscapeatlas_host_uptime_seconds${hostFilter})`),
  target("R", `max by (host, host_name) (dnsnetscapeatlas_host_load_1${hostFilter})`),
  target("S", `max by (host, host_name) (dnsnetscapeatlas_host_load_5${hostFilter})`),
  target("T", `max by (host, host_name) (dnsnetscapeatlas_host_load_15${hostFilter})`),
  target("U", `max by (host, host_name, interface, link_state) (dnsnetscapeatlas_network_interface_link_info${hostFilter})`),
  target("V", `max by (host, host_name, interface, link_state) (dnsnetscapeatlas_network_interface_speed_bits_per_second${hostFilter})`),
  target("W", `max by (host, host_name, observer, vantage) (dnsnetscapeatlas_discovery_enabled${workstationFilter})`),
  target("X", `max by (host, host_name) (dnsnetscapeatlas_snapshot_timestamp_seconds${hostFilter})`),
  // Keep the complete stable site identity. Dropping resolver/path/url before
  // the max would turn split-DNS or per-path mixed results into a false
  // positive whenever any one observation is reachable.
  target("Y", `max by (observer, host, host_name, vantage, site, url, domain, resolved_ip, scheme, port, path, resolver, resolver_address) (dnsnetscapeatlas_site_probe_reachable${workstationFilter})`),
  target("Z", `max by (observer, host, host_name, vantage, target_name, domain, target_address, target_port, resolver, resolver_address, error_class) (dnsnetscapeatlas_tcp_probe_success${workstationFilter})`),
  target("AA", `max by (observer, host, host_name, vantage) (dnsnetscapeatlas_discovery_timestamp_seconds${workstationFilter})`),
];

const interfacePanel = dashboard.panels.find((candidate) => candidate.id === 8);
if (interfacePanel) {
  interfacePanel.title = "Host interfaces and addresses";
  interfacePanel.description = "Interface, IP, CIDR, discovered subnet, and internal/external address placement.";
  interfacePanel.targets = [
    target("A", `max by (host, host_name, interface, ip, cidr, subnet, zone) (dnsnetscapeatlas_host_ip_info${hostFilter})`),
  ];
}

const listenerPanel = dashboard.panels.find((candidate) => candidate.id === 9);
if (listenerPanel) {
  listenerPanel.title = "Listening ports and services";
  listenerPanel.targets = [
    target("A", "max by (host, host_name, bind_ip, port, process, protocol) (dnsnetscapeatlas_listener_info{host=~\"${host:pipe}\",protocol=~\"${protocol:regex}\"})"),
  ];
}

const freshAgentsPanel = dashboard.panels.find((candidate) => candidate.id === 1);
if (freshAgentsPanel?.targets?.[0]) {
  freshAgentsPanel.description = "Agents that reported within the last 3 minutes (three times the default 60-second metrics interval).";
  freshAgentsPanel.targets[0].expr =
    'count((time() - dnsnetscapeatlas_snapshot_timestamp_seconds{host=~"${host:pipe}"}) < 180) or vector(0)';
}

const flowPanel = dashboard.panels.find((candidate) => candidate.id === 10);
if (flowPanel) {
  flowPanel.title = "Daily network flows";
  flowPanel.description = "Observed source and target subnets, processes, protocols, ports, and traffic metadata.";
  flowPanel.targets = [
    target("A", `max by (${flowLabels}) (dnsnetscapeatlas_flow_info${flowFilter})`),
  ];
}

for (const dashboardPanel of dashboard.panels ?? []) {
  for (const queryTarget of dashboardPanel.targets ?? []) {
    if (typeof queryTarget.expr === "string") {
      queryTarget.expr = queryTarget.expr.replaceAll("${host:regex}", "${host:pipe}");
    }
  }
}

dashboard.version = Math.max(Number(dashboard.version) || 0, 8);
fs.writeFileSync(dashboardPath, `${JSON.stringify(dashboard, null, 2)}\n`);

if (fs.existsSync(sitesDashboardPath) && fs.existsSync(siteMapPath)) {
  const sitesDashboard = JSON.parse(fs.readFileSync(sitesDashboardPath, "utf8"));
  const sitePanel = sitesDashboard.panels?.find((candidate) => candidate.id === 5);
  if (!sitePanel) {
    throw new Error("Sites topology panel (id=5) was not found");
  }
  sitePanel.options = sitePanel.options ?? {};
  sitePanel.options.getOption = normalizeNewlines(
    fs.readFileSync(siteMapPath, "utf8")
  ).trimEnd();

  const siteFilter =
    '{host=~"${host:pipe}",vantage=~"${vantage:regex}",site=~"${site:regex}"}';
  const siteIdentityLabels =
    "observer, host, vantage, site, url, domain, scheme, port, path, resolved_ip, resolver, resolver_address";
  const siteInfoLabels =
    `${siteIdentityLabels}, host_name, target_source, server, content_type, technologies, tls_subject, tls_issuer, tls_version, error_class`;
  const siteMetrics = {
    A: ["dnsnetscapeatlas_site_probe_info", siteInfoLabels],
    B: ["dnsnetscapeatlas_site_probe_success", siteIdentityLabels],
    C: ["dnsnetscapeatlas_site_http_status_code", siteIdentityLabels],
    D: ["dnsnetscapeatlas_site_duration_milliseconds", siteIdentityLabels],
    E: ["dnsnetscapeatlas_site_tls_valid", siteIdentityLabels],
    F: ["dnsnetscapeatlas_site_tls_not_after_timestamp_seconds", siteIdentityLabels],
    K: ["dnsnetscapeatlas_site_content_changed", siteIdentityLabels],
    L: ["dnsnetscapeatlas_site_content_changes_total", siteIdentityLabels],
    M: ["dnsnetscapeatlas_site_content_changed_timestamp_seconds", siteIdentityLabels],
    N: ["dnsnetscapeatlas_site_probe_reachable", siteIdentityLabels],
  };
  for (const panelID of [5, 6]) {
    const observationPanel = sitesDashboard.panels?.find(
      (candidate) => candidate.id === panelID
    );
    if (!observationPanel) {
      continue;
    }
    const otherTargets = (observationPanel.targets ?? []).filter(
      (query) => !siteMetrics[query.refId]
    );
    const observationTargets = Object.entries(siteMetrics).map(
      ([refId, [metric, labels]]) =>
        target(refId, `max by (${labels}) (${metric}${siteFilter})`)
    );
    observationPanel.targets = [...observationTargets, ...otherTargets];
  }

  const reachablePanel = sitesDashboard.panels?.find(
    (candidate) => candidate.id === 2
  );
  if (reachablePanel?.targets?.[0]) {
    reachablePanel.title = "Reachable observations";
    reachablePanel.description =
      "Configured endpoints that returned an HTTP response from the selected vantage, even when a redirect was blocked.";
    reachablePanel.targets[0].expr =
      `sum(dnsnetscapeatlas_site_probe_reachable${siteFilter} == 1) or vector(0)`;
  }
  const failedPanel = sitesDashboard.panels?.find(
    (candidate) => candidate.id === 3
  );
  if (failedPanel) {
    failedPanel.title = "Probe errors";
    failedPanel.description =
      "Probes that did not complete because of a network, body-read, or redirect-policy error.";
  }

  const catalogFilter =
    '{host=~"${host:pipe}",vantage=~"${vantage:regex}"}';
  let catalogPanel = sitesDashboard.panels?.find(
    (candidate) => candidate.id === 12
  );
  if (!catalogPanel) {
    const tableTemplate = sitesDashboard.panels?.find(
      (candidate) => candidate.id === 7
    );
    if (!tableTemplate) {
      throw new Error("Catalog status table template (id=7) was not found");
    }
    catalogPanel = JSON.parse(JSON.stringify(tableTemplate));
    sitesDashboard.panels.push(catalogPanel);
  }
  catalogPanel.id = 12;
  catalogPanel.title = "Automatic catalog and discovery workload status";
  catalogPanel.description =
    "Per-agent health of the read-only Prometheus vhost catalog plus actually scheduled DNS/site/TCP jobs. Compare accepted catalog targets with site jobs; limit flags expose deterministic safety truncation.";
  catalogPanel.gridPos = { h: 8, w: 24, x: 0, y: 62 };
  catalogPanel.targets = [
    target(
      "A",
      `max by (observer, host, host_name, vantage, error_class) (dnsnetscapeatlas_target_catalog_info${catalogFilter})`
    ),
    target(
      "B",
      `max by (observer, host, vantage) (dnsnetscapeatlas_target_catalog_enabled${catalogFilter})`
    ),
    target(
      "C",
      `max by (observer, host, vantage) (dnsnetscapeatlas_target_catalog_up${catalogFilter})`
    ),
    target(
      "D",
      `max by (observer, host, vantage) (dnsnetscapeatlas_target_catalog_targets${catalogFilter})`
    ),
    target(
      "E",
      `max by (observer, host, vantage) (dnsnetscapeatlas_target_catalog_limit_reached${catalogFilter})`
    ),
    target(
      "F",
      `max by (observer, host, vantage) (dnsnetscapeatlas_target_catalog_timestamp_seconds${catalogFilter})`
    ),
    target(
      "G",
      `max by (observer, host, vantage, kind) (dnsnetscapeatlas_discovery_jobs_scheduled${catalogFilter})`
    ),
    target(
      "H",
      `max by (observer, host, vantage, kind) (dnsnetscapeatlas_discovery_job_limit${catalogFilter})`
    ),
    target(
      "I",
      `max by (observer, host, vantage, kind) (dnsnetscapeatlas_discovery_job_limit_reached${catalogFilter})`
    ),
  ];

  sitesDashboard.version = Math.max(Number(sitesDashboard.version) || 0, 3);
  fs.writeFileSync(sitesDashboardPath, `${JSON.stringify(sitesDashboard, null, 2)}\n`);
}
