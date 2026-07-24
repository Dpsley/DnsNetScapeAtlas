const fs = require("fs");

const dashboard = JSON.parse(fs.readFileSync("grafana/dnsnetscapeatlas-dashboard.json", "utf8"));
const panel = dashboard.panels.find((candidate) => candidate.id === 5);
const source = fs.readFileSync("grafana/network-map.js", "utf8").trimEnd();

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

function frame(refId, rows) {
  const keys = [...new Set(rows.flatMap((row) => Object.keys(row)))];
  return {
    refId,
    length: rows.length,
    fields: keys.map((name) => ({
      name,
      type: name === "Value" ? "number" : "string",
      values: rows.map((row) => row[name]),
    })),
  };
}

function flow(overrides) {
  return {
    observer: "app-agent-01",
    source_host: "api.example.test",
    source_ip: "10.42.1.58",
    source_company_public: "false",
    source_zone: "internal",
    source_subnet: "10.42.1.0/24",
    source_process: "php",
    target_host: "edge-agent-01",
    target_ip: "10.42.1.61",
    target_company_public: "false",
    target_zone: "internal",
    target_subnet: "10.42.1.0/24",
    target_process: "nginx",
    protocol: "tcp",
    target_port: "443",
    gateway_host: "",
    gateway_ip: "",
    gateway_zone: "",
    gateway_subnet: "",
    gateway_interface: "",
    Value: 1,
    ...overrides,
  };
}

const flows = [
  flow({ observer: "app-agent-01", protocol: "tcp", target_port: "443", Value: 1 }),
  flow({ observer: "edge-agent-01", protocol: "tcp", target_port: "443", Value: 1 }),
  flow({ protocol: "tcp", target_port: "80", target_process: "apache", Value: 1 }),
  flow({
    observer: "edge-agent-01",
    source_host: "edge-agent-01", source_ip: "10.42.1.61", source_process: "curl",
    target_host: "api.example.test", target_ip: "10.42.1.58", target_process: "nginx",
    target_port: "443", Value: 1,
  }),
  flow({
    observer: "edge-agent-01",
    source_host: "edge-agent-01", source_ip: "10.42.1.61", source_process: "nginx",
    target_host: "db-01", target_ip: "10.42.2.20", target_zone: "internal", target_subnet: "10.42.2.0/24",
    target_process: "postgres", target_port: "5432", gateway_host: "10.42.2.1", gateway_ip: "10.42.2.1",
    gateway_zone: "internal", gateway_subnet: "10.42.2.0/24", gateway_interface: "eth0", Value: 1,
  }),
  flow({
    observer: "edge-agent-01",
    source_host: "external-client", source_ip: "198.51.100.54", source_zone: "external", source_subnet: "",
    source_process: "unknown", target_host: "edge-agent-01", target_ip: "10.42.1.61",
    target_process: "nginx", target_port: "443", Value: 2,
  }),
  flow({
    observer: "edge-agent-01",
    source_host: "ip:172.19.0.17", source_ip: "172.19.0.17", source_zone: "internal", source_subnet: "172.19.0.0/16",
    source_local: "true", source_process: "docker-proxy", target_host: "api.example.test", target_ip: "10.42.1.58",
    target_process: "nginx", target_port: "443", Value: 1,
  }),
];

const transmit = flows.map((row, index) => ({ ...row, Value: (index + 1) * 1000 }));
const hosts = [
  { ip: "10.42.1.58", host: "api.example.test", zone: "internal", interface: "eth0", cidr: "10.42.1.58/24", subnet: "10.42.1.0/24", company_public: "false", Value: 1 },
  { ip: "10.42.1.61", host: "edge-agent-01", zone: "internal", interface: "eth0", cidr: "10.42.1.61/24", subnet: "10.42.1.0/24", company_public: "false", Value: 1 },
  { ip: "198.51.100.55", host: "edge-agent-01", zone: "external", interface: "ens3", cidr: "198.51.100.55/24", subnet: "", company_public: "false", Value: 1 },
  { ip: "172.19.0.1", host: "edge-agent-01", zone: "internal", interface: "docker0", cidr: "172.19.0.1/16", subnet: "172.19.0.0/16", company_public: "false", Value: 1 },
  { ip: "203.0.113.60", host: "public-agent-01", zone: "external", interface: "ens3", cidr: "203.0.113.60/24", subnet: "", company_public: "true", Value: 1 },
  { ip: "10.42.2.20", host: "db-01", zone: "internal", interface: "eth0", cidr: "10.42.2.20/24", subnet: "10.42.2.0/24", company_public: "false", Value: 1 },
];
const hostNames = [...new Set(hosts.map((row) => row.host))];
const systems = hostNames.map((host) => ({ host, os_name: "Debian GNU/Linux", os_version: "12", kernel: "6.1.0", architecture: "amd64", Value: 1 }));
const memoryTotal = hostNames.map((host) => ({ host, Value: 8_000_000_000 }));
const memoryAvailable = hostNames.map((host) => ({ host, Value: 4_000_000_000 }));
const diskTotal = hostNames.map((host) => ({ host, device: "/dev/sda1", mount_point: "/", filesystem: "ext4", Value: 100_000_000_000 }));
const diskAvailable = hostNames.map((host) => ({ host, device: "/dev/sda1", mount_point: "/", filesystem: "ext4", Value: 60_000_000_000 }));
const interfaces = hosts.map((row) => ({ host: row.host, interface: row.interface, mac_address: "00:11:22:33:44:55", mtu: "1500", flags: "up", Value: 1 }));
const listeners = [
  { host: "edge-agent-01", bind_ip: "0.0.0.0", port: "443", process: "nginx", protocol: "tcp", Value: 1 },
  { host: "db-01", bind_ip: "10.42.2.20", port: "5432", process: "postgres", protocol: "tcp", Value: 1 },
];
const inferredPaths = [{
  observer: "edge-agent-01", path_id: "a1b2c3d4", source_host: "external-client", source_ip: "198.51.100.54", source_zone: "external", source_subnet: "",
  via_host: "edge-agent-01", via_ingress_ip: "10.42.1.61", via_egress_ip: "10.42.1.61", via_zone: "internal", via_subnet: "10.42.1.0/24",
  target_host: "db-01", target_ip: "10.42.2.20", target_zone: "internal", target_subnet: "10.42.2.0/24",
  process: "nginx", confidence: "same_pid", ingress_protocol: "tcp", ingress_port: "443", egress_protocol: "tcp", egress_port: "5432", Value: 2,
}];
const inferredTransmit = inferredPaths.map((row) => ({ ...row, Value: 8_000 }));

const context = {
  panel: {
    chart: { getWidth: () => 1600, getHeight: () => 800 },
    data: {
      series: [
        frame("A", flows), frame("B", transmit), frame("C", hosts), frame("D", systems),
        frame("E", memoryTotal), frame("F", memoryAvailable), frame("G", diskTotal), frame("H", diskAvailable),
        frame("I", interfaces), frame("J", listeners), frame("K", inferredPaths), frame("L", inferredTransmit),
      ],
    },
  },
  grafana: { theme: { isDark: true } },
};

assert(panel.type === "volkovlabs-echarts-panel", "network map must use Business Charts");
assert(panel.options.getOption.trimEnd() === source, "embedded Charts Function differs from network-map.js");

const option = new Function("context", panel.options.getOption)(context);
const graph = option.series[0];
const directLinks = graph.links.filter((link) => link.kind === "direct");
const inferredLinks = graph.links.filter((link) => link.kind === "inferred");

assert(graph.layout === "none", `expected fixed node layout, got ${graph.layout}`);
assert(option.animation === false, "chart animation must stay disabled between refreshes");
assert(graph.draggable === false, "nodes must not float after dragging");
assert(graph.data.length === 6, `expected 6 nodes including gateway, got ${graph.data.length}`);
assert(directLinks.length === 5, `expected 5 grouped directional arrows, got ${directLinks.length}`);
assert(inferredLinks.length === 2, `expected two separate inferred route segments, got ${inferredLinks.length}`);
assert(graph.data.find((node) => node.id === "host:api.example.test").name === "api.example.test", "agent hostname was not used");
assert(graph.data.every((node) => [0, 1, 2].includes(node.category)), "zones must be only internal, external, or mixed");
assert(graph.data.every((node) => Number.isFinite(node.x) && Number.isFinite(node.y)), "node coordinates must be finite");
assert(new Set(graph.data.map((node) => `${node.x}|${node.y}`)).size === graph.data.length, "nodes overlap at identical coordinates");

const ag = graph.data.find((node) => node.id === "host:api.example.test");
const core = graph.data.find((node) => node.id === "host:edge-agent-01");
const db = graph.data.find((node) => node.id === "host:db-01");
const corporatePublic = graph.data.find((node) => node.id === "host:public-agent-01");
const external = graph.data.find((node) => node.ip === "198.51.100.54");
assert(external.y < core.y && core.y < corporatePublic.y && corporatePublic.y < db.y, "nodes are not arranged in external, hosting, company public, local tiers");
assert(ag.itemStyle.color !== db.itemStyle.color, "different internal subnets must receive stable different colors");
assert(core.zone === "mixed" && core.ip === "198.51.100.55", "mixed host must display its external address");

const agToCore = directLinks.find((link) => link.source === "host:api.example.test" && link.target === "host:edge-agent-01");
assert(agToCore && agToCore.details.length === 2, "protocols in one direction must share one arrow");
assert(agToCore.active === 2, `duplicate observers inflated grouped active count to ${agToCore.active}`);
assert(agToCore.details.some((detail) => detail.targetPort === "443") && agToCore.details.some((detail) => detail.targetPort === "80"), "grouped arrow lost protocol details");
assert(graph.links.some((link) => link.kind === "direct" && link.source === "ip:198.51.100.54" && link.target === "host:edge-agent-01"), "direct external -> proxy arrow is missing");
assert(graph.links.some((link) => link.kind === "inferred" && link.source === "ip:198.51.100.54" && link.target === "host:edge-agent-01"), "inferred route must remain separate from an existing direct arrow");
assert(graph.links.some((link) => link.kind === "direct" && link.source === "host:edge-agent-01" && link.target === "ip:10.42.2.1"), "gateway ingress segment is missing");
assert(graph.links.some((link) => link.kind === "direct" && link.source === "ip:10.42.2.1" && link.target === "host:db-01"), "gateway egress segment is missing");
assert(!graph.data.some((node) => node.id === "ip:172.19.0.17"), "local Docker endpoint must be merged into its observer host");

const directTooltip = option.tooltip.formatter({ dataType: "edge", data: agToCore });
assert(directTooltip.includes("tcp:443") && directTooltip.includes("tcp:80"), "direct arrow tooltip lost grouped flow details");
const inferredTooltip = option.tooltip.formatter({ dataType: "edge", data: inferredLinks[0] });
assert(inferredTooltip.includes("Inferred multi-host path") && inferredTooltip.includes("nginx"), "inferred route tooltip is incomplete");
const hostTooltip = option.tooltip.formatter({ dataType: "node", data: graph.data.find((node) => node.id === "host:edge-agent-01") });
assert(hostTooltip.includes("Debian GNU/Linux") && hostTooltip.includes("Open ports") && hostTooltip.includes("eth0") && hostTooltip.includes("MTU 1500") && hostTooltip.includes("Disks"), "host tooltip is missing collected parameters");

const noisyFlows = Array.from({ length: 40 }, (_, index) => flow({
  observer: "edge-agent-01",
  source_host: `ip:198.51.100.${100 + index}`,
  source_ip: `198.51.100.${100 + index}`,
  source_zone: "external",
  source_subnet: "",
  source_process: "unknown",
  target_host: "edge-agent-01",
  target_ip: "10.42.1.61",
  target_process: "nginx",
  target_port: "443",
  Value: index + 1,
}));
const noisyTransmit = noisyFlows.map((row, index) => ({ ...row, Value: (index + 1) * 10_000 }));
const noisyContext = {
  ...context,
  panel: {
    ...context.panel,
    data: {
      series: [
        frame("A", [...flows, ...noisyFlows]), frame("B", [...transmit, ...noisyTransmit]),
        frame("C", hosts), frame("D", systems), frame("E", memoryTotal), frame("F", memoryAvailable),
        frame("G", diskTotal), frame("H", diskAvailable), frame("I", interfaces), frame("J", listeners),
        frame("K", inferredPaths), frame("L", inferredTransmit),
      ],
    },
  },
};
const noisyOption = new Function("context", panel.options.getOption)(noisyContext);
const noisyGraph = noisyOption.series[0];
const noisyExternal = noisyGraph.data.filter((node) => node.tier === "unmanaged-external");
assert(noisyExternal.length === 41, `expected all 41 unmanaged external nodes, got ${noisyExternal.length}`);
assert(!noisyExternal.some((node) => node.aggregateExternal), "external endpoints must not be aggregated");
assert(
  noisyExternal.every((node) => node.label?.show === false),
  `external endpoint labels must be hover-only: ${JSON.stringify(noisyExternal.map((node) => ({ id: node.id, label: node.label })))}`
);
assert(new Set(noisyExternal.map((node) => `${node.x}|${node.y}`)).size === 41, "external endpoints overlap at identical positions");
assert(new Set(noisyExternal.map((node) => node.y)).size > 1, "external endpoints were not split across rows");
assert(noisyExternal.every((node) => Number.isFinite(node.x) && Number.isFinite(node.y)), "external endpoint coordinates are invalid");
assert(
  noisyGraph.links.filter((link) => noisyExternal.some((node) => node.id === link.source || node.id === link.target)).length >= 41,
  "external arrows were dropped"
);
assert(noisyGraph.edgeLabel.show === false && noisyGraph.emphasis.edgeLabel.show === true, "edge labels must be hover-only");
assert(noisyGraph.roam === true && noisyGraph.scaleLimit.max >= 6, "network map zoom is not enabled");
assert(noisyGraph.label.formatter({ data: noisyGraph.data.find((node) => node.id === "host:edge-agent-01") }) === "edge-agent-01", "agent labels must stay compact");

assert(option.legend.data.join("|") === "Internal|External|Mixed", "legend must expose only the three supported zones");
assert(option.graphic.some((item) => item.type === "line"), "network split divider is missing");
assert(panel.targets[0].expr.includes("gateway_ip") && panel.targets[0].expr.includes("source_company_public") && panel.targets[10].expr.includes("inferred_path"), "dashboard queries omit route or company network data");

const repeatedGraph = new Function("context", panel.options.getOption)(context).series[0];
assert(
  JSON.stringify(graph.data.map(({ id, x, y }) => ({ id, x, y }))) === JSON.stringify(repeatedGraph.data.map(({ id, x, y }) => ({ id, x, y }))),
  "node positions changed for identical data"
);

console.log(`network map: ${graph.data.length} nodes, ${directLinks.length} grouped arrows, ${inferredLinks.length} inferred segments`);
