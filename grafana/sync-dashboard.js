const fs = require("fs");
const path = require("path");

const dashboardPath = path.join(__dirname, "dnsnetscapeatlas-dashboard.json");
const mapPath = path.join(__dirname, "network-map.js");
const dashboard = JSON.parse(fs.readFileSync(dashboardPath, "utf8"));
const panel = dashboard.panels.find((candidate) => candidate.id === 5);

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
const flowFilter = '{observer=~"${host:regex}",protocol=~"${protocol:regex}"}';
const pathFilter = '{observer=~"${host:regex}",ingress_protocol=~"${protocol:regex}",egress_protocol=~"${protocol:regex}"}';
const recentPaths = `(time() - max by (observer, path_id) (dnsnetscapeatlas_inferred_path_last_seen_timestamp_seconds${pathFilter})) < 3600`;

panel.description = "Fixed four-tier host map: unmanaged external endpoints, hosting agents, company public agents, then subnet-clustered local networks. Direct traffic is grouped by direction; routed private flows include their selected gateway as two segments.";
panel.options.getOption = fs.readFileSync(mapPath, "utf8").trimEnd();
panel.targets = [
  target("A", `max by (${flowLabels}) (dnsnetscapeatlas_flow_active_connections${flowFilter})`),
  target("B", `max by (${flowLabels}) (dnsnetscapeatlas_flow_transmit_bits_per_second${flowFilter})`),
  target("C", "max by (ip, host, zone, interface, cidr, subnet, company_public) (dnsnetscapeatlas_host_ip_info)"),
  target("D", "max by (host, os_name, os_version, kernel, architecture) (dnsnetscapeatlas_host_system_info)"),
  target("E", "max by (host) (dnsnetscapeatlas_host_memory_total_bytes)"),
  target("F", "max by (host) (dnsnetscapeatlas_host_memory_available_bytes)"),
  target("G", "max by (host, device, mount_point, filesystem) (dnsnetscapeatlas_host_disk_total_bytes)"),
  target("H", "max by (host, device, mount_point, filesystem) (dnsnetscapeatlas_host_disk_available_bytes)"),
  target("I", "max by (host, interface, mac_address, mtu, flags) (dnsnetscapeatlas_network_interface_info)"),
  target("J", "max by (host, bind_ip, port, process, protocol) (dnsnetscapeatlas_listener_info)"),
  target("K", `max by (${pathLabels}) (dnsnetscapeatlas_inferred_path_active_connections${pathFilter}) and on (observer, path_id) (${recentPaths})`),
  target("L", `max by (${pathLabels}) (dnsnetscapeatlas_inferred_path_transmit_bits_per_second${pathFilter}) and on (observer, path_id) (${recentPaths})`),
];

const interfacePanel = dashboard.panels.find((candidate) => candidate.id === 8);
if (interfacePanel) {
  interfacePanel.title = "Host interfaces and addresses";
  interfacePanel.description = "Interface, IP, CIDR, discovered subnet, and internal/external address placement.";
  interfacePanel.targets = [
    target("A", "max by (host, interface, ip, cidr, subnet, zone) (dnsnetscapeatlas_host_ip_info)"),
  ];
}

const listenerPanel = dashboard.panels.find((candidate) => candidate.id === 9);
if (listenerPanel) {
  listenerPanel.title = "Listening ports and services";
  listenerPanel.targets = [
    target("A", "max by (host, bind_ip, port, process, protocol) (dnsnetscapeatlas_listener_info{protocol=~\"${protocol:regex}\"})"),
  ];
}

const flowPanel = dashboard.panels.find((candidate) => candidate.id === 10);
if (flowPanel) {
  flowPanel.title = "Daily network flows";
  flowPanel.description = "Observed source and target subnets, processes, protocols, ports, and traffic metadata.";
  flowPanel.targets = [
    target("A", `max by (${flowLabels}) (dnsnetscapeatlas_flow_info${flowFilter})`),
  ];
}

dashboard.version = Math.max(Number(dashboard.version) || 0, 6);
fs.writeFileSync(dashboardPath, `${JSON.stringify(dashboard, null, 2)}\n`);
