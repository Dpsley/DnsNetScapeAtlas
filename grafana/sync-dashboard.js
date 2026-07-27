const fs = require("fs");
const path = require("path");

const dashboardPath = path.join(__dirname, "dnsnetscapeatlas-dashboard.json");
const mapPath = path.join(__dirname, "network-map.js");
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

const flowLabels = "observer, source_host, source_ip, source_company_public, source_local, source_zone, source_subnet, source_process, target_host, target_ip, target_company_public, target_local, target_zone, target_subnet, target_process, protocol, target_port, gateway_host, gateway_ip, gateway_zone, gateway_subnet, gateway_interface";
const pathLabels = "observer, path_id, source_host, source_ip, source_zone, source_subnet, via_host, via_ingress_ip, via_egress_ip, via_zone, via_subnet, target_host, target_ip, target_zone, target_subnet, process, confidence, ingress_protocol, ingress_port, egress_protocol, egress_port";
const hostFilter = '{host=~"${host:pipe}"}';
const observerFilter = '{observer=~"${host:pipe}"}';
const flowFilter = '{observer=~"${host:pipe}",protocol=~"${protocol:regex}"}';
const pathFilter = '{observer=~"${host:pipe}",ingress_protocol=~"${protocol:regex}",egress_protocol=~"${protocol:regex}"}';
const recentPaths = `(time() - max by (observer, path_id) (dnsnetscapeatlas_inferred_path_last_seen_timestamp_seconds${pathFilter})) < 3600`;

panel.description = "Compact topology map grouped by CIDR. Flows missing gateway labels fall back to gateway_info; Internet traffic is shown through the gateway and company external address to its final endpoint. Hover a cyan node to highlight every segment of every route it originated and reveal the final IP. Agent labels use the local host_id.";
panel.options.getOption = normalizeNewlines(fs.readFileSync(mapPath, "utf8")).trimEnd();
panel.targets = [
  target("A", `max by (${flowLabels}) (dnsnetscapeatlas_flow_active_connections${flowFilter})`),
  target("B", `max by (${flowLabels}) (dnsnetscapeatlas_flow_transmit_bits_per_second${flowFilter})`),
  target("C", `max by (ip, host, zone, interface, cidr, subnet, company_public) (dnsnetscapeatlas_host_ip_info${hostFilter})`),
  target("D", `max by (host, os_name, os_version, kernel, architecture) (dnsnetscapeatlas_host_system_info${hostFilter})`),
  target("E", `max by (host) (dnsnetscapeatlas_host_memory_total_bytes${hostFilter})`),
  target("F", `max by (host) (dnsnetscapeatlas_host_memory_available_bytes${hostFilter})`),
  target("G", `max by (host, device, mount_point, filesystem) (dnsnetscapeatlas_host_disk_total_bytes${hostFilter})`),
  target("H", `max by (host, device, mount_point, filesystem) (dnsnetscapeatlas_host_disk_available_bytes${hostFilter})`),
  target("I", `max by (host, interface, mac_address, mtu, flags) (dnsnetscapeatlas_network_interface_info${hostFilter})`),
  target("J", `max by (host, bind_ip, port, process, protocol) (dnsnetscapeatlas_listener_info${hostFilter})`),
  target("K", `max by (${pathLabels}) (dnsnetscapeatlas_inferred_path_active_connections${pathFilter}) and on (observer, path_id) (${recentPaths})`),
  target("L", `max by (${pathLabels}) (dnsnetscapeatlas_inferred_path_transmit_bits_per_second${pathFilter}) and on (observer, path_id) (${recentPaths})`),
  target("M", `max by (observer, gateway_host, gateway_ip, gateway_zone, gateway_subnet, gateway_interface, destination_subnet, route_metric) (dnsnetscapeatlas_gateway_info${observerFilter})`),
  target("N", `max by (host, host_id, zone) (dnsnetscapeatlas_agent_info${hostFilter})`),
];

const interfacePanel = dashboard.panels.find((candidate) => candidate.id === 8);
if (interfacePanel) {
  interfacePanel.title = "Host interfaces and addresses";
  interfacePanel.description = "Interface, IP, CIDR, discovered subnet, and internal/external address placement.";
  interfacePanel.targets = [
    target("A", `max by (host, interface, ip, cidr, subnet, zone) (dnsnetscapeatlas_host_ip_info${hostFilter})`),
  ];
}

const listenerPanel = dashboard.panels.find((candidate) => candidate.id === 9);
if (listenerPanel) {
  listenerPanel.title = "Listening ports and services";
  listenerPanel.targets = [
    target("A", "max by (host, bind_ip, port, process, protocol) (dnsnetscapeatlas_listener_info{host=~\"${host:pipe}\",protocol=~\"${protocol:regex}\"})"),
  ];
}

const freshAgentsPanel = dashboard.panels.find((candidate) => candidate.id === 1);
if (freshAgentsPanel?.targets?.[0]) {
  freshAgentsPanel.description = "Agents that reported within the last 65 minutes. The window matches the hourly randomized push schedule.";
  freshAgentsPanel.targets[0].expr =
    'count((time() - dnsnetscapeatlas_snapshot_timestamp_seconds{host=~"${host:pipe}"}) < 3900) or vector(0)';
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

dashboard.version = Math.max(Number(dashboard.version) || 0, 7);
fs.writeFileSync(dashboardPath, `${JSON.stringify(dashboard, null, 2)}\n`);
