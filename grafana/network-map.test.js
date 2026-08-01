const fs = require("fs");

const dashboard = JSON.parse(fs.readFileSync("grafana/dnsnetscapeatlas-dashboard.json", "utf8"));
const panel = dashboard.panels.find((candidate) => candidate.id === 5);
const normalizeNewlines = (value) => value.replace(/\r\n?/g, "\n");
const source = normalizeNewlines(fs.readFileSync("grafana/network-map.js", "utf8")).trimEnd();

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
  flow({
    observer: "app-agent-01",
    source_host: "api.example.test", source_ip: "10.42.1.58", source_process: "curl",
    target_host: "ip:10.50.3.44", target_ip: "10.50.3.44", target_zone: "internal", target_subnet: "private",
    target_process: "unknown", target_port: "8443", gateway_host: "10.42.1.1", gateway_ip: "10.42.1.1",
    gateway_zone: "internal", gateway_subnet: "10.42.1.0/24", gateway_interface: "eth0", Value: 1,
  }),
  flow({
    observer: "app-agent-01",
    source_host: "api.example.test", source_ip: "10.42.1.58", source_process: "python",
    target_host: "ip:155.212.204.7", target_ip: "155.212.204.7", target_zone: "external", target_subnet: "",
    target_process: "unknown", target_port: "443", gateway_host: "", gateway_ip: "",
    gateway_zone: "", gateway_subnet: "", gateway_interface: "", Value: 1,
  }),
  flow({
    observer: "app-agent-01",
    source_host: "api.example.test", source_ip: "10.42.1.58", source_process: "ssh",
    target_host: "ip:10.101.1.3", target_ip: "10.101.1.3", target_zone: "internal", target_subnet: "private",
    target_process: "sshd", target_port: "22", gateway_host: "10.42.1.1", gateway_ip: "10.42.1.1",
    gateway_zone: "internal", gateway_subnet: "10.42.1.0/24", gateway_interface: "eth0", Value: 1,
  }),
  flow({
    observer: "app-agent-01",
    source_host: "api.example.test", source_ip: "10.42.1.58", source_process: "ssh",
    target_host: "ip:10.101.3.13", target_ip: "10.101.3.13", target_zone: "internal", target_subnet: "private",
    target_process: "sshd", target_port: "22", gateway_host: "10.42.1.1", gateway_ip: "10.42.1.1",
    gateway_zone: "internal", gateway_subnet: "10.42.1.0/24", gateway_interface: "eth0", Value: 1,
  }),
];

const transmit = flows.map((row, index) => ({ ...row, Value: (index + 1) * 1000 }));
const hosts = [
  { ip: "10.42.1.58", host: "api.example.test", zone: "internal", interface: "eth0", cidr: "10.42.1.58/24", subnet: "10.42.1.0/24", company_public: "false", Value: 1 },
  { ip: "15.8.0.3", host: "api.example.test", zone: "external", interface: "OpenVPN Data Channel Offload", cidr: "15.8.0.3/24", subnet: "", company_public: "false", Value: 1 },
  { ip: "10.42.1.61", host: "edge-agent-01", zone: "internal", interface: "eth0", cidr: "10.42.1.61/24", subnet: "10.42.1.0/24", company_public: "false", Value: 1 },
  { ip: "198.51.100.55", host: "edge-agent-01", zone: "external", interface: "ens3", cidr: "198.51.100.55/24", subnet: "", company_public: "false", Value: 1 },
  { ip: "172.19.0.1", host: "edge-agent-01", zone: "internal", interface: "docker0", cidr: "172.19.0.1/16", subnet: "172.19.0.0/16", company_public: "false", Value: 1 },
  { ip: "203.0.113.60", host: "public-agent-01", zone: "external", interface: "ens3", cidr: "203.0.113.60/24", subnet: "", company_public: "true", Value: 1 },
  { ip: "10.42.2.20", host: "db-01", zone: "internal", interface: "eth0", cidr: "10.42.2.20/24", subnet: "10.42.2.0/24", company_public: "false", Value: 1 },
];
const gateways = [
  {
    observer: "app-agent-01", gateway_host: "10.42.1.1", gateway_ip: "10.42.1.1",
    gateway_zone: "internal", gateway_subnet: "10.42.1.0/24", gateway_interface: "eth0",
    destination_subnet: "0.0.0.0/0", route_metric: "100", Value: 1,
  },
  {
    observer: "edge-agent-01", gateway_host: "10.42.2.1", gateway_ip: "10.42.2.1",
    gateway_zone: "internal", gateway_subnet: "10.42.2.0/24", gateway_interface: "eth0",
    destination_subnet: "10.42.2.0/24", route_metric: "20", Value: 1,
  },
  {
    observer: "app-agent-01", gateway_host: "10.42.1.1", gateway_ip: "10.42.1.1",
    gateway_zone: "internal", gateway_subnet: "10.42.1.0/24", gateway_interface: "eth0",
    destination_subnet: "10.50.0.0/16", route_metric: "30", Value: 1,
  },
];
const hostNames = [...new Set(hosts.map((row) => row.host))];
const identities = hostNames.map((host) => ({
  host,
  host_id: host === "api.example.test" ? "app-agent-01" : host,
  zone: "internal",
  Value: 1,
}));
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
const hardware = hostNames.map((host) => ({
  host,
  cpu_model: "Example Xeon",
  virtualization: "kvm",
  container: "",
  Value: 1,
}));
const logicalCPUs = hostNames.map((host) => ({ host, Value: 4 }));
const uptime = hostNames.map((host) => ({ host, Value: 172800 }));
const load1 = hostNames.map((host) => ({ host, Value: 0.25 }));
const load5 = hostNames.map((host) => ({ host, Value: 0.2 }));
const load15 = hostNames.map((host) => ({ host, Value: 0.15 }));
const interfaceLinks = interfaces.map((row) => ({
  host: row.host,
  interface: row.interface,
  link_state: "up",
  Value: 1,
}));
const interfaceSpeeds = interfaceLinks.map((row) => ({
  ...row,
  Value: 1_000_000_000,
}));
const nowSeconds = Math.floor(Date.now() / 1000);
const workstationVantages = [{
  host: "app-agent-01",
  host_name: "api.example.test",
  observer: "app-agent-01",
  vantage: "corp-pc",
  Value: 1,
}];
const snapshotTimestamps = identities.map((row, index) => ({
  host: row.host_id || row.host,
  host_name: row.host,
  Value: nowSeconds - (index === 1 ? 700 : 30),
}));
const discoveryTimestamps = workstationVantages.map((row) => ({
  ...row,
  Value: nowSeconds - 30,
}));
const siteReachability = [
  {
    observer: "app-agent-01", host: "app-agent-01", host_name: "api.example.test",
    vantage: "corp-pc", site: "edge-site", url: "https://edge.example.test/health",
    domain: "edge-agent-01", resolved_ip: "10.42.1.61", scheme: "https", port: "443",
    path: "/health", resolver: "corp", resolver_address: "192.168.100.23", Value: 1,
  },
  {
    observer: "app-agent-01", host: "app-agent-01", host_name: "api.example.test",
    vantage: "corp-pc", site: "edge-site", url: "https://edge.example.test/admin",
    domain: "edge-agent-01", resolved_ip: "10.42.1.61", scheme: "https", port: "443",
    path: "/admin", resolver: "split", resolver_address: "192.168.200.23", Value: 0,
  },
];
const tcpReachability = [
  {
    observer: "app-agent-01", host: "app-agent-01", host_name: "api.example.test",
    vantage: "corp-pc", target_name: "internal-api", domain: "internal-api.example.test",
    target_address: "10.50.3.44", target_port: "8443", resolver: "corp",
    resolver_address: "192.168.100.23", Value: 1,
  },
  {
    observer: "app-agent-01", host: "app-agent-01", host_name: "api.example.test",
    vantage: "corp-pc", target_name: "db-primary", domain: "db-01",
    target_address: "10.42.2.20", target_port: "5432", resolver: "corp",
    resolver_address: "192.168.100.23", Value: 1,
  },
  {
    observer: "app-agent-01", host: "app-agent-01", host_name: "api.example.test",
    vantage: "corp-pc", target_name: "db-alt", domain: "db-01",
    target_address: "10.42.2.20", target_port: "6432", resolver: "corp",
    resolver_address: "192.168.100.23", Value: 0,
  },
  {
    observer: "app-agent-01", host: "app-agent-01", host_name: "api.example.test",
    vantage: "corp-pc", target_name: "external-ssh", domain: "external.example.test",
    target_address: "155.212.204.7", target_port: "22", resolver: "corp",
    resolver_address: "192.168.100.23", Value: 0,
  },
  {
    observer: "app-agent-01", host: "app-agent-01", host_name: "api.example.test",
    vantage: "corp-pc", target_name: "dns-failed", domain: "missing.example.test",
    target_address: "", target_port: "443", resolver: "corp",
    resolver_address: "192.168.100.23", error_class: "dns", Value: 0,
  },
];
const inferredPaths = [{
  observer: "edge-agent-01", path_id: "a1b2c3d4", source_host: "external-client", source_ip: "198.51.100.54", source_zone: "external", source_subnet: "",
  via_host: "edge-agent-01", via_ingress_ip: "10.42.1.61", via_egress_ip: "10.42.1.61", via_zone: "internal", via_subnet: "10.42.1.0/24",
  target_host: "db-01", target_ip: "10.42.2.20", target_zone: "internal", target_subnet: "10.42.2.0/24",
  process: "nginx", confidence: "same_pid", ingress_protocol: "tcp", ingress_port: "443", egress_protocol: "tcp", egress_port: "5432", Value: 2,
}];
const inferredTransmit = inferredPaths.map((row) => ({ ...row, Value: 8_000 }));

function chartMock() {
  const handlers = {};
  const zrHandlers = {};
  const actions = [];
  const updates = [];
  const zrRefreshes = [];
  const zr = {
    handlers: zrHandlers,
    on: (event, handler) => { zrHandlers[event] = handler; },
    off: (event, handler) => {
      if (zrHandlers[event] === handler) {
        delete zrHandlers[event];
      }
    },
    refresh: () => { zrRefreshes.push(true); },
  };
  const mock = {
    handlers,
    zrHandlers,
    actions,
    updates,
    zrRefreshes,
    model: null,
    getWidth: () => 1600,
    getHeight: () => 800,
    getZr: () => zr,
    getModel: () => mock.model,
    convertToPixel: (_finder, value) => value,
    on: (event, handler) => { handlers[event] = handler; },
    off: (event, handler) => {
      if (handlers[event] === handler) {
        delete handlers[event];
      }
    },
    dispatchAction: (action) => { actions.push(action); },
    setOption: (option, settings) => { updates.push({ option, settings }); },
  };
  return mock;
}

const chart = chartMock();
const context = {
  panel: {
    chart,
    data: {
      series: [
        frame("A", flows), frame("B", transmit), frame("C", hosts), frame("D", systems),
        frame("E", memoryTotal), frame("F", memoryAvailable), frame("G", diskTotal), frame("H", diskAvailable),
        frame("I", interfaces), frame("J", listeners), frame("K", inferredPaths), frame("L", inferredTransmit),
        frame("M", gateways), frame("N", identities), frame("O", hardware), frame("P", logicalCPUs),
        frame("Q", uptime), frame("R", load1), frame("S", load5), frame("T", load15),
        frame("U", interfaceLinks), frame("V", interfaceSpeeds),
        frame("W", workstationVantages), frame("X", snapshotTimestamps),
        frame("Y", siteReachability), frame("Z", tcpReachability),
        frame("AA", discoveryTimestamps),
      ],
    },
  },
  grafana: { theme: { isDark: true } },
};

assert(panel.type === "volkovlabs-echarts-panel", "network map must use Business Charts");
assert(
  normalizeNewlines(panel.options.getOption).trimEnd() === source,
  "embedded Charts Function differs from network-map.js"
);

const option = new Function("context", panel.options.getOption)(context);
const graph = option.series[0];
const directLinks = graph.links.filter((link) => link.kind === "direct");
const inferredLinks = graph.links.filter((link) => link.kind === "inferred");

assert(graph.layout === "none", `expected fixed node layout, got ${graph.layout}`);
assert(option.animation === false, "chart animation must stay disabled between refreshes");
assert(graph.draggable === false, "nodes must not float after dragging");
assert(
  graph.emphasis.focus === "none" &&
  graph.blur.itemStyle.opacity === 0.12 &&
  graph.blur.lineStyle.opacity === 0.025,
  "optimized highlight must preserve the reference version's dimming values"
);
assert(graph.data.length === 18, `expected endpoints, one multihomed address card, one unresolved target, and five CIDR zone cards, got ${graph.data.length}`);
assert(directLinks.length === 11, `expected 11 grouped directional arrows, got ${directLinks.length}`);
assert(inferredLinks.length === 2, `expected two separate inferred route segments, got ${inferredLinks.length}`);
assert(
  graph.data.find((node) => node.id === "host:app-agent-01").name === "api.example.test",
  "stable host_id was not used as identity while keeping the old host label for display"
);
assert(graph.data.every((node) => [0, 1, 2, 3, 4, 5, 6].includes(node.category)), "node category is outside the documentation topology classes");
assert(graph.data.every((node) => Number.isFinite(node.x) && Number.isFinite(node.y)), "node coordinates must be finite");
assert(new Set(graph.data.map((node) => `${node.x}|${node.y}`)).size === graph.data.length, "nodes overlap at identical coordinates");
assert(
  graph.links.filter((link) => link.kind !== "reachability").every((link) => link.lineStyle.width === 1.4) &&
    graph.links.filter((link) => link.kind === "reachability").every((link) => link.lineStyle.width === 2.4),
  "workstation probe routes must be visually stronger than passive topology lines"
);
assert(
  option.tooltip.enterable === true &&
    option.tooltip.alwaysShowContent === false &&
    option.tooltip.hideDelay === 1000,
  "tooltip must remain enterable for one second and then hide when it is not hovered"
);

const ag = graph.data.find((node) => node.id === "host:app-agent-01");
const core = graph.data.find((node) => node.id === "host:edge-agent-01");
const db = graph.data.find((node) => node.id === "host:db-01");
const external = graph.data.find((node) => node.ip === "198.51.100.54");
const networkZones = graph.data.filter((node) => node.role === "network-zone");
const reachabilityLinks = graph.links.filter((link) => link.kind === "reachability");
const coreInternalAddress = graph.data.find((node) =>
  node.id === "address:edge-agent-01:10.42.1.61"
);
const unresolvedProbeTarget = graph.data.find((node) => node.unresolvedProbe);
assert(
  ag.x < core.x && core.x < graph.data.find((node) => node.isGateway).x &&
    graph.data.find((node) => node.isGateway).x < Math.min(...networkZones.map((node) => node.x)),
  "documentation routing order must be workstation → edge → gateway → CIDR zones"
);
assert(core.zone === "mixed" && core.ip === "198.51.100.55", "mixed host must display its external address");
assert(external.itemStyle.color === "#D95F59", "unknown external node must be red");
assert(
  Array.isArray(ag.symbolSize) && ag.symbolSize[0] === 188 &&
    Array.isArray(core.symbolSize) &&
    external.symbolSize <= 18,
  "managed machines must render as PDF-style cards while Internet endpoints stay compact"
);
assert(
  ag.zone === "internal" &&
    ag.role === "workstation" &&
    ag.ip === "10.42.1.58",
  `explicit corp-pc vantage did not become the workstation card: ${JSON.stringify({
    zone: ag.zone,
    role: ag.role,
    ip: ag.ip,
  })}`
);
assert(ag.freshnessStatus === "fresh" && core.freshnessStatus === "stale", "agent freshness markers do not reflect snapshot age");
assert(graph.data.filter((node) => node.isGateway).every((node) => node.accentColor === "#2979FF"), "gateways must keep the blue routing accent");
assert(ag.parentGateway === "ip:10.42.1.1", `agent was not placed behind its subnet gateway: ${ag.parentGateway}`);
assert(db.parentGateway === "ip:10.42.2.1", `database was not placed behind its routed gateway: ${db.parentGateway}`);
const firstGateway = graph.data.find((node) => node.id === "ip:10.42.1.1");
const positionedGateways = graph.data.filter((node) => node.isGateway);
assert(
  new Set(positionedGateways.map((gateway) => gateway.x)).size === 1 &&
    new Set(positionedGateways.map((gateway) => gateway.y)).size === positionedGateways.length &&
    positionedGateways.every((gateway) => Array.isArray(gateway.symbolSize)),
  "gateways must form a distinct vertical transit column"
);
assert(
  networkZones.length === 5 && networkZones.every((zone) => zone.nodeType === "network-zone" && Array.isArray(zone.symbolSize)),
  "every populated server CIDR must have one explicit dashed network-zone card"
);
for (const zone of networkZones) {
  const bounds = zone.layoutBounds;
  assert(bounds, `CIDR ${zone.subnet} has no calculated layout bounds`);
  for (const memberID of zone.members) {
    const member = graph.data.find((node) => node.id === memberID);
    const size = Array.isArray(member.symbolSize)
      ? member.symbolSize
      : [member.symbolSize, member.symbolSize];
    assert(
      member.x - size[0] / 2 >= bounds.left &&
        member.x + size[0] / 2 <= bounds.right &&
        member.y - size[1] / 2 >= bounds.top &&
        member.y + size[1] / 2 <= bounds.bottom,
      `member ${member.id} overflows CIDR card ${zone.subnet}`
    );
  }
}
for (let leftIndex = 0; leftIndex < networkZones.length; leftIndex += 1) {
  for (let rightIndex = leftIndex + 1; rightIndex < networkZones.length; rightIndex += 1) {
    const left = networkZones[leftIndex].layoutBounds;
    const right = networkZones[rightIndex].layoutBounds;
    const overlaps = left.left < right.right && left.right > right.left &&
      left.top < right.bottom && left.bottom > right.top;
    assert(!overlaps, `CIDR cards ${networkZones[leftIndex].subnet} and ${networkZones[rightIndex].subnet} overlap`);
  }
}
assert(
  coreInternalAddress?.zone === "internal" &&
    coreInternalAddress.networkZoneID === "zone:10.42.1.0/24" &&
    coreInternalAddress.canonicalNodeID === "host:edge-agent-01",
  "probe to a multihomed host was not represented by its observed internal interface address"
);
assert(
  graph.links.some((link) =>
    link.kind === "reachability" &&
    link.source === "zone:10.42.1.0/24" &&
    link.target === coreInternalAddress.id
  ) &&
    !graph.links.some((link) =>
      link.kind === "reachability" &&
      link.source === "host:public-agent-01" &&
      link.target === coreInternalAddress.id
    ),
  "internal probe address of a mixed host was incorrectly routed through the public egress"
);
assert(
  unresolvedProbeTarget && !unresolvedProbeTarget.ip &&
    graph.links.some((link) =>
      link.kind === "reachability" &&
      link.target === unresolvedProbeTarget.id &&
      link.status === "failed"
    ),
  "DNS failure disappeared from the workstation access map"
);
const routedUnknown = graph.data.find((node) => node.ip === "10.50.3.44");
assert(routedUnknown.subnet === "10.50.0.0/16" && routedUnknown.subnetGroup === "10.50.0.0/16" && routedUnknown.parentGateway === "ip:10.42.1.1", `route CIDR was not applied to an agentless endpoint: ${JSON.stringify(routedUnknown)}`);
assert(routedUnknown.networkZoneID === "zone:10.50.0.0/16", "routed endpoint is not contained by its CIDR card");
assert(
  graph.links.some((link) => link.kind === "topology" && link.source === firstGateway.id && link.target === routedUnknown.networkZoneID) &&
    graph.links.some((link) => link.kind === "topology" && link.source === routedUnknown.networkZoneID && link.target === routedUnknown.id),
  "gateway → CIDR zone → server placement chain is incomplete"
);
const singleton1011 = graph.data.find((node) => node.ip === "10.101.1.3");
const singleton1013 = graph.data.find((node) => node.ip === "10.101.3.13");
assert(singleton1011.subnetGroup === "10.101.1.0/24" && singleton1013.subnetGroup === "10.101.3.0/24", "private fallback mixed singleton hosts from different /24 subnets");
assert(
  singleton1011.gatewayTree === singleton1013.gatewayTree &&
    singleton1011.subnetCluster !== singleton1013.subnetCluster &&
    (singleton1011.x !== singleton1013.x || singleton1011.y !== singleton1013.y),
  "single-member cyan subnets were not separated inside their gateway tree"
);
assert(
  ["reachable", "mixed", "failed"].every((status) => reachabilityLinks.some((link) => link.status === status)) &&
    reachabilityLinks.filter((link) => link.status === "reachable").every((link) => link.lineStyle.color === "#22C55E") &&
    reachabilityLinks.filter((link) => link.status === "mixed").every((link) => link.lineStyle.color === "#F59E0B") &&
    reachabilityLinks.filter((link) => link.status === "failed").every((link) => link.lineStyle.color === "#EF4444"),
  "workstation access evidence must render green, amber, and red routes"
);
const coreAddressReachability = reachabilityLinks.find((link) =>
  link.target === coreInternalAddress.id
);
const coreAddressReachabilityTooltip = option.tooltip.formatter({
  dataType: "edge",
  data: coreAddressReachability,
});
assert(
  coreAddressReachability?.status === "mixed" &&
    coreAddressReachability.evidence.length === 2 &&
    coreAddressReachabilityTooltip.includes("/health") &&
    coreAddressReachabilityTooltip.includes("/admin") &&
    coreAddressReachabilityTooltip.includes("192.168.100.23") &&
    coreAddressReachabilityTooltip.includes("192.168.200.23"),
  "split-DNS or per-URL HTTP evidence was collapsed before mixed aggregation"
);
const coreAddressZone = graph.data.find((node) =>
  node.id === coreInternalAddress.networkZoneID
);
chart.actions.length = 0;
chart.handlers.mouseover({
  dataType: "edge",
  data: coreAddressReachability,
  event: {
    offsetX: coreAddressZone.x,
    offsetY: coreAddressZone.layoutBounds.top + 18,
  },
});
assert(
  !chart.actions.some((action) => action.type === "showTip" && action.dataType === "node") &&
    chart.actions.some((action) => action.type === "highlight" && action.batch?.[0]?.dataType === "edge"),
  "large CIDR background card steals hover from the probe route drawn inside it"
);
chart.zrHandlers.globalout();
const failedReachabilityTooltip = option.tooltip.formatter({
  dataType: "edge",
  data: reachabilityLinks.find((link) => link.status === "failed"),
});
assert(
  failedReachabilityTooltip.includes("probe failed") &&
    failedReachabilityTooltip.includes("does not prove the whole server is down"),
  "failed workstation probe tooltip overstates host unavailability"
);
const staleChart = chartMock();
const agingDiscoveryTimestamps = discoveryTimestamps.map((row) => ({
  ...row,
  Value: nowSeconds - 450,
}));
const agingOption = new Function("context", panel.options.getOption)({
  ...context,
  panel: {
    ...context.panel,
    chart: chartMock(),
    data: {
      series: context.panel.data.series.map((series) =>
        series.refId === "AA" ? frame("AA", agingDiscoveryTimestamps) : series
      ),
    },
  },
});
const agingReachability = agingOption.series[0].links.filter((link) =>
  link.kind === "reachability"
);
assert(
  agingReachability.length > 0 &&
    agingReachability.every((link) => link.status !== "stale"),
  "normal 5-minute discovery interval is incorrectly shown as stale between passes"
);
const staleDiscoveryTimestamps = discoveryTimestamps.map((row) => ({
  ...row,
  Value: nowSeconds - 1800,
}));
const staleContext = {
  ...context,
  panel: {
    ...context.panel,
    chart: staleChart,
    data: {
      series: context.panel.data.series.map((series) =>
        series.refId === "AA" ? frame("AA", staleDiscoveryTimestamps) : series
      ),
    },
  },
};
const staleOption = new Function("context", panel.options.getOption)(staleContext);
const staleReachability = staleOption.series[0].links.filter((link) =>
  link.kind === "reachability"
);
const staleContextWorkstation = staleOption.series[0].data.find((node) =>
  node.id === "host:app-agent-01"
);
assert(
  staleReachability.length > 0 &&
    staleReachability.every((link) =>
      link.status === "stale" &&
      link.lineStyle.color === "#94A3B8" &&
      link.lineStyle.type === "dotted"
    ) &&
    staleContextWorkstation.freshnessStatus === "fresh" &&
    staleOption.tooltip.formatter({
      dataType: "edge",
      data: staleReachability[0],
    }).includes("No fresh probe evidence"),
  "old discovery results are still presented as current reachability evidence despite a fresh agent snapshot"
);
assert(
  option.graphic.filter((item) => item.type === "rect").length >= 3 &&
    option.graphic.some((item) => item.style?.text?.startsWith("МОЙ ПК / 10.42.1.0/24")) &&
    ["МАРШРУТИЗАЦИЯ / TRANSIT", "СЕТИ И СЕРВЕРЫ"].every((caption) =>
      option.graphic.some((item) => item.style?.text === caption)
    ),
  "PDF-style routing sections and captions are missing"
);
const compactChart = chartMock();
compactChart.getWidth = () => 900;
compactChart.getHeight = () => 600;
const compactOption = new Function("context", panel.options.getOption)({
  ...context,
  panel: { ...context.panel, chart: compactChart },
});
const compactSections = compactOption.graphic.filter((item) => item.type === "rect");
const compactEntryRight = compactSections[0].left + compactSections[0].shape.width;
const compactTransitRight = compactSections[1].left + compactSections[1].shape.width;
const compactNetworkLeft = 900 - compactSections[2].right - compactSections[2].shape.width;
assert(
  compactEntryRight < compactSections[1].left && compactTransitRight < compactNetworkLeft,
  "PDF-style section containers overlap at a compact Grafana width"
);

const cgnatChart = chartMock();
const cgnatContext = {
  panel: {
    chart: cgnatChart,
    data: {
      series: [
        frame("C", [{
          ip: "100.100.1.20",
          host: "cgnat-agent.test",
          zone: "external",
          interface: "Ethernet",
          cidr: "100.100.1.20/24",
          subnet: "",
          company_public: "false",
          Value: 1,
        }]),
        frame("M", [{
          observer: "cgnat-agent.test",
          gateway_host: "100.100.1.1",
          gateway_ip: "100.100.1.1",
          gateway_zone: "external",
          gateway_subnet: "100.100.1.0/24",
          gateway_interface: "Ethernet",
          destination_subnet: "0.0.0.0/0",
          route_metric: "10",
          Value: 1,
        }]),
        frame("N", [{
          host: "cgnat-agent.test",
          host_id: "cgnat-pc",
          zone: "external",
          Value: 1,
        }]),
      ],
    },
  },
  grafana: { theme: { isDark: true } },
};
const cgnatGraph = new Function("context", panel.options.getOption)(cgnatContext).series[0];
const cgnatAgent = cgnatGraph.data.find((node) => node.id === "host:cgnat-pc");
const cgnatGateway = cgnatGraph.data.find((node) => node.id === "ip:100.100.1.1");
assert(
  cgnatAgent.zone === "internal" &&
    cgnatAgent.role === "behind-gateway" &&
    cgnatAgent.parentGateway === cgnatGateway.id &&
    cgnatAgent.y > cgnatGateway.y,
  `CGNAT workstation was not placed below its gateway: ${JSON.stringify(cgnatAgent)}`
);

const agToCore = directLinks.find((link) => link.source === "host:app-agent-01" && link.target === "host:edge-agent-01");
assert(agToCore && agToCore.details.length === 2, "protocols in one direction must share one arrow");
assert(agToCore.active === 2, `duplicate observers inflated grouped active count to ${agToCore.active}`);
assert(agToCore.details.some((detail) => detail.targetPort === "443") && agToCore.details.some((detail) => detail.targetPort === "80"), "grouped arrow lost protocol details");
assert(graph.links.some((link) => link.kind === "direct" && link.source === "ip:198.51.100.54" && link.target === "host:edge-agent-01"), "direct external -> proxy arrow is missing");
assert(graph.links.some((link) => link.kind === "inferred" && link.source === "ip:198.51.100.54" && link.target === "host:edge-agent-01"), "inferred route must remain separate from an existing direct arrow");
assert(graph.links.some((link) => link.kind === "direct" && link.source === "host:edge-agent-01" && link.target === "ip:10.42.2.1"), "gateway ingress segment is missing");
assert(graph.links.some((link) => link.kind === "direct" && link.source === "ip:10.42.2.1" && link.target === "host:db-01"), "gateway egress segment is missing");
assert(graph.links.some((link) => link.kind === "topology" && link.topologyRole === "workstation-uplink" && link.source === "host:app-agent-01" && link.target === "ip:10.42.1.1"), "workstation routed uplink is missing");
assert(
  graph.links.some((link) => link.kind === "topology" && link.source === "ip:10.42.2.1" && link.target === "zone:10.42.2.0/24") &&
    graph.links.some((link) => link.kind === "topology" && link.source === "zone:10.42.2.0/24" && link.target === "host:db-01"),
  "routed gateway → network zone → database placement is missing"
);
assert(!graph.links.some((link) => link.kind === "direct" && link.source === "host:app-agent-01" && link.target === "ip:155.212.204.7"), "internal agent still bypasses its gateway on an external flow");
assert(graph.links.some((link) => link.kind === "direct" && link.source === "ip:10.42.1.1" && link.target === "host:public-agent-01"), "gateway to company external egress segment is missing");
const companyToInternet = graph.links.find((link) => link.kind === "direct" && link.source === "host:public-agent-01" && link.target === "ip:155.212.204.7");
assert(companyToInternet && companyToInternet.details.some((detail) => detail.egressPublicIPs.includes("203.0.113.60")), "company external to Internet segment or public egress evidence is missing");
const gatewaySegment = graph.links.find((link) => link.kind === "direct" && link.source === "host:app-agent-01" && link.target === "ip:10.42.1.1");
const gatewaySegmentTooltip = option.tooltip.formatter({ dataType: "edge", data: gatewaySegment });
assert(
  gatewaySegmentTooltip.includes("Full route to final address") &&
  gatewaySegmentTooltip.includes("10.42.1.1") &&
  gatewaySegmentTooltip.includes("203.0.113.60") &&
  gatewaySegmentTooltip.includes("155.212.204.7"),
  "gateway ingress tooltip does not identify the complete route and final Internet address"
);
assert(graph.links.some((link) => link.kind === "topology" && link.topologyRole === "public-egress" && link.source === "ip:10.42.1.1" && link.target === "host:public-agent-01"), "gateway public-egress topology link is missing");
assert(!graph.data.some((node) => node.id === "ip:172.19.0.17"), "local Docker endpoint must be merged into its observer host");

const nodeGraphicPaths = graph.data.map(() => ({
  zlevel: 0,
  z: 0,
  z2: 0,
  redraws: 0,
  markRedraw() { this.redraws += 1; },
}));
const edgeGraphicGroups = graph.links.map(() => ({
  zlevel: 5,
  z: 5,
  z2: 5,
  redraws: 0,
  child: {
    zlevel: 5,
    z: 5,
    z2: 5,
    redraws: 0,
    markRedraw() { this.redraws += 1; },
  },
  markRedraw() { this.redraws += 1; },
  traverse(callback) { callback(this.child); },
}));
chart.model = {
  getSeriesById: (seriesID) => seriesID === graph.id
    ? [{
      getData: () => ({
        eachItemGraphicEl: (callback) => {
          nodeGraphicPaths.forEach((symbolPath) => callback({
            getSymbolPath: () => symbolPath,
          }));
        },
      }),
      getEdgeData: () => ({
        eachItemGraphicEl: (callback) => edgeGraphicGroups.forEach(callback),
      }),
    }]
    : [],
};
chart.handlers.finished();
assert(
  nodeGraphicPaths.every((symbolPath, index) =>
    symbolPath.zlevel === (graph.data[index].role === "network-zone" ? 1 : 10) &&
    symbolPath.z === (graph.data[index].role === "network-zone" ? 1 : 10) &&
    symbolPath.z2 === (graph.data[index].role === "network-zone" ? 1 : 1000) &&
    symbolPath.redraws === 1
  ) &&
    edgeGraphicGroups.every((edgeGroup) =>
      edgeGroup.zlevel === 0 &&
      edgeGroup.z === 0 &&
      edgeGroup.z2 === 0 &&
      edgeGroup.child.zlevel === 0 &&
      edgeGroup.child.z === 0 &&
      edgeGroup.child.z2 === 0
    ) &&
    chart.zrRefreshes.length === 1,
  "server cards were not raised above route lines or CIDR containers were not kept behind them"
);

chart.actions.length = 0;
chart.handlers.mouseover({
  dataType: "edge",
  data: gatewaySegment,
  event: { offsetX: ag.x, offsetY: ag.y },
});
const redirectedNodeTip = chart.actions.find((action) => action.type === "showTip");
assert(
  redirectedNodeTip?.dataType === "node" &&
    redirectedNodeTip.dataIndex === graph.data.indexOf(ag),
  "an edge below a node captured hover instead of redirecting it to the node"
);
chart.zrHandlers.globalout();

chart.actions.length = 0;
chart.updates.length = 0;
chart.handlers.mouseover({ dataType: "node", data: ag });
const nodeEdgeHighlight = chart.actions.find((action) =>
  action.type === "highlight" && action.batch?.[0]?.dataType === "edge"
);
const highlightedLinkIDs = (nodeEdgeHighlight?.batch ?? [])
  .map((item) => graph.links[item.dataIndex].id);
assert(
  highlightedLinkIDs.includes("direct:ip:10.42.1.1:host:public-agent-01") &&
  highlightedLinkIDs.includes("direct:host:public-agent-01:ip:155.212.204.7"),
  "cyan-node hover did not highlight route segments after the gateway"
);
const nodeHighlight = chart.actions.find((action) =>
  action.type === "highlight" && action.batch?.[0]?.dataType === "node"
);
const highlightedNodeIDs = (nodeHighlight?.batch ?? [])
  .map((item) => graph.data[item.dataIndex].id);
assert(
  highlightedNodeIDs.includes("ip:155.212.204.7") && graph.emphasis.label.show === true,
  "cyan-node hover did not reveal the final Internet endpoint label"
);
assert(chart.updates.length === 0, "cyan-node hover performed an expensive full setOption update");
chart.zrHandlers.globalout();
assert(chart.actions.some((action) => action.type === "downplay"), "cyan-node route highlight was not cleared after leaving the chart");

chart.actions.length = 0;
chart.handlers.mouseover({ dataType: "node", data: db });
const targetRouteAction = chart.actions.find((action) =>
  action.type === "highlight" && action.batch?.[0]?.dataType === "edge"
);
const targetRouteLinkIDs = (targetRouteAction?.batch ?? [])
  .map((item) => graph.links[item.dataIndex].id);
assert(
  targetRouteLinkIDs.includes("direct:host:edge-agent-01:ip:10.42.2.1") &&
    targetRouteLinkIDs.includes("direct:ip:10.42.2.1:host:db-01"),
  "target-node hover starts at the gateway instead of revealing the real upstream source"
);
assert(
  !targetRouteLinkIDs.some((linkID) =>
    linkID === `reachability:host:public-agent-01:ip:155.212.204.7` ||
    linkID.endsWith(`:${unresolvedProbeTarget.id}`)
  ),
  "server hover highlights unrelated workstation probe destinations"
);
const targetRouteNodeAction = chart.actions.find((action) =>
  action.type === "highlight" && action.batch?.[0]?.dataType === "node"
);
const targetRouteNodeIDs = (targetRouteNodeAction?.batch ?? [])
  .map((item) => graph.data[item.dataIndex].id);
assert(
  targetRouteNodeIDs.includes("host:edge-agent-01") &&
    targetRouteNodeIDs.includes("ip:10.42.2.1") &&
    targetRouteNodeIDs.includes("host:db-01"),
  "target-node hover does not identify source, gateway, and destination nodes"
);
assert(
  db.emphasis.focus.edge
    .map((index) => graph.links[index].id)
    .includes("direct:host:edge-agent-01:ip:10.42.2.1"),
  "target node does not carry its complete upstream route focus"
);
chart.zrHandlers.globalout();

chart.actions.length = 0;
chart.handlers.mouseover({
  seriesType: "graph",
  dataIndex: graph.data.indexOf(ag),
  data: { role: "behind-gateway" },
  name: ag.name,
});
const businessChartsNodeAction = chart.actions.find((action) =>
  action.type === "highlight" && action.batch?.[0]?.dataType === "edge"
);
const businessChartsNodeLinkIDs = (businessChartsNodeAction?.batch ?? [])
  .map((item) => graph.links[item.dataIndex].id);
assert(
  businessChartsNodeLinkIDs.includes("direct:ip:10.42.1.1:host:public-agent-01") &&
  businessChartsNodeLinkIDs.includes("direct:host:public-agent-01:ip:155.212.204.7"),
  "Business Charts node event without dataType/id did not highlight the full originated route"
);
chart.zrHandlers.globalout();

chart.actions.length = 0;
chart.updates.length = 0;
chart.handlers.mouseover({ dataType: "edge", data: gatewaySegment });
const edgeRouteAction = chart.actions.find((action) =>
  action.type === "highlight" && action.batch?.[0]?.dataType === "edge"
);
const edgeRouteLinkIDs = (edgeRouteAction?.batch ?? [])
  .map((item) => graph.links[item.dataIndex].id);
assert(
  edgeRouteLinkIDs.includes("direct:ip:10.42.1.1:host:public-agent-01") &&
  edgeRouteLinkIDs.includes("direct:host:public-agent-01:ip:155.212.204.7"),
  "source-to-gateway edge hover did not render its downstream arrows"
);
const edgeNodeAction = chart.actions.find((action) =>
  action.type === "highlight" && action.batch?.[0]?.dataType === "node"
);
const edgeRouteNodeIDs = (edgeNodeAction?.batch ?? [])
  .map((item) => graph.data[item.dataIndex].id);
assert(
  edgeRouteNodeIDs.includes("ip:10.42.1.1") &&
  edgeRouteNodeIDs.includes("host:public-agent-01") &&
  edgeRouteNodeIDs.includes("ip:155.212.204.7"),
  "source-to-gateway edge hover did not highlight downstream gateway, egress, and destination nodes"
);
assert(
  graph.emphasis.label.show === true &&
  graph.data.find((node) => node.id === "ip:155.212.204.7").emphasis.itemStyle.shadowBlur === 14,
  "source-to-gateway edge hover did not reveal the destination label"
);
assert(chart.updates.length === 0, "edge hover performed an expensive full setOption update");
assert(
  gatewaySegment.emphasis.focus.edge
    .map((index) => graph.links[index].id)
    .includes("direct:host:public-agent-01:ip:155.212.204.7") &&
  gatewaySegment.emphasis.focus.node
    .map((index) => graph.data[index].id)
    .includes("ip:155.212.204.7"),
  "source-to-gateway edge does not carry the complete route focus used for fast dimming"
);

const directTooltip = option.tooltip.formatter({ dataType: "edge", data: agToCore });
assert(directTooltip.includes("tcp:443") && directTooltip.includes("tcp:80"), "direct arrow tooltip lost grouped flow details");
assert(
  option.tooltip.extraCssText.includes("max-height:45vh") &&
  option.tooltip.extraCssText.includes("max-width:min(520px,45vw)"),
  "tooltip must be size-limited so it cannot cover the map"
);
const tooltipBelowCursor = option.tooltip.position(
  [100, 100],
  {},
  null,
  null,
  { contentSize: [300, 240], viewSize: [1600, 800] }
);
const tooltipNearEdge = option.tooltip.position(
  [1500, 740],
  {},
  null,
  null,
  { contentSize: [500, 700], viewSize: [1600, 800] }
);
assert(
  tooltipBelowCursor[0] > 100 && tooltipBelowCursor[1] > 100,
  "tooltip was not positioned below and to the right of the cursor"
);
assert(
  tooltipNearEdge[0] < 1500 && tooltipNearEdge[1] < 740,
  "tooltip did not flip away from the chart edge"
);
const inferredTooltip = option.tooltip.formatter({ dataType: "edge", data: inferredLinks[0] });
assert(inferredTooltip.includes("Inferred multi-host path") && inferredTooltip.includes("nginx"), "inferred route tooltip is incomplete");
const hostTooltip = option.tooltip.formatter({ dataType: "node", data: graph.data.find((node) => node.id === "host:edge-agent-01") });
assert(
  hostTooltip.includes("Debian GNU/Linux") &&
    hostTooltip.includes("Example Xeon") &&
    hostTooltip.includes("Uptime: 2d") &&
    hostTooltip.includes("Load 1/5/15") &&
    hostTooltip.includes("1.0 Gb/s") &&
    hostTooltip.includes("Open ports") &&
    hostTooltip.includes("eth0") &&
    hostTooltip.includes("MTU 1500") &&
    hostTooltip.includes("Disks"),
  "host tooltip is missing system, hardware, load, link-speed, or service parameters"
);
const serializedHostNode = {
  ...graph.data.find((node) => node.id === "host:edge-agent-01"),
  host: { interfaces: {}, disks: {} },
};
const serializedHostTooltip = option.tooltip.formatter({ dataType: "node", data: serializedHostNode });
assert(
  serializedHostTooltip.includes("eth0") && serializedHostTooltip.includes("Disks"),
  "host tooltip did not recover canonical Map data after ECharts serialized the node"
);
const identityTooltip = option.tooltip.formatter({ dataType: "node", data: ag });
assert(identityTooltip.includes("Host ID: app-agent-01") && identityTooltip.includes("DNS name: api.example.test"), "host tooltip does not distinguish local ID from reverse DNS");
const addressEndpointTooltip = option.tooltip.formatter({
  dataType: "node",
  data: coreInternalAddress,
});
assert(
  addressEndpointTooltip.includes("Observed interface address: 10.42.1.61") &&
    addressEndpointTooltip.includes("canonical card host:edge-agent-01"),
  "multihomed address card tooltip lost its canonical host relationship"
);
const gatewayTooltip = option.tooltip.formatter({ dataType: "node", data: graph.data.find((node) => node.id === "ip:10.42.1.1") });
assert(gatewayTooltip.includes("Routes") && gatewayTooltip.includes("0.0.0.0/0"), "gateway tooltip is missing route-table evidence");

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
        frame("K", inferredPaths), frame("L", inferredTransmit), frame("M", gateways), frame("N", identities),
      ],
    },
  },
};
const noisyOption = new Function("context", panel.options.getOption)(noisyContext);
const noisyGraph = noisyOption.series[0];
const noisyExternal = noisyGraph.data.filter((node) => node.tier === "unmanaged-external");
assert(noisyExternal.length === 42, `expected all 42 unmanaged external nodes, got ${noisyExternal.length}`);
assert(!noisyExternal.some((node) => node.aggregateExternal), "external endpoints must not be aggregated");
assert(
  noisyExternal.every((node) => node.label?.show === false),
  `external endpoint labels must be hover-only: ${JSON.stringify(noisyExternal.map((node) => ({ id: node.id, label: node.label })))}`
);
assert(new Set(noisyExternal.map((node) => `${node.x}|${node.y}`)).size === 42, "external endpoints overlap at identical positions");
assert(new Set(noisyExternal.map((node) => node.y)).size > 1, "external endpoints were not split across rows");
assert(noisyExternal.every((node) => Number.isFinite(node.x) && Number.isFinite(node.y)), "external endpoint coordinates are invalid");
assert(
  noisyGraph.links.filter((link) => noisyExternal.some((node) => node.id === link.source || node.id === link.target)).length >= 41,
  "external arrows were dropped"
);
assert(
  noisyGraph.edgeLabel.show === true &&
    noisyGraph.edgeLabel.formatter({ data: noisyGraph.links.find((link) => link.kind === "direct") }) === "" &&
    noisyGraph.emphasis.edgeLabel.show === true,
  "passive flow labels must remain hover-only while probe labels stay visible"
);
assert(noisyGraph.roam === true && noisyGraph.scaleLimit.max >= 6, "network map zoom is not enabled");
assert(noisyGraph.label.formatter({ data: noisyGraph.data.find((node) => node.id === "host:edge-agent-01") }).includes("edge-agent-01"), "agent card label lost its compact display name");

const expandingSubnetFlows = Array.from({ length: 18 }, (_, index) => {
  const subnetIndex = 20 + Math.floor(index / 6);
  const hostIndex = 10 + index % 6;
  return flow({
    observer: "app-agent-01",
    source_host: "api.example.test",
    source_ip: "10.42.1.58",
    source_process: "worker",
    target_host: `ip:10.200.${subnetIndex}.${hostIndex}`,
    target_ip: `10.200.${subnetIndex}.${hostIndex}`,
    target_zone: "internal",
    target_subnet: `10.200.${subnetIndex}.0/24`,
    target_process: "service",
    target_port: String(8000 + index),
    gateway_host: "10.42.1.1",
    gateway_ip: "10.42.1.1",
    gateway_zone: "internal",
    gateway_subnet: "10.42.1.0/24",
    gateway_interface: "eth0",
    Value: 1,
  });
});
const expandingContext = {
  ...context,
  panel: {
    ...context.panel,
    data: {
      series: [
        frame("A", [...flows, ...expandingSubnetFlows]),
        frame("B", [
          ...transmit,
          ...expandingSubnetFlows.map((row) => ({ ...row, Value: 1000 })),
        ]),
        frame("C", hosts), frame("D", systems), frame("E", memoryTotal), frame("F", memoryAvailable),
        frame("G", diskTotal), frame("H", diskAvailable), frame("I", interfaces), frame("J", listeners),
        frame("K", inferredPaths), frame("L", inferredTransmit), frame("M", gateways), frame("N", identities),
      ],
    },
  },
};
const expandingGraph = new Function("context", panel.options.getOption)(expandingContext).series[0];
for (const subnet of ["10.200.20.0/24", "10.200.21.0/24", "10.200.22.0/24"]) {
  const members = expandingGraph.data
    .filter((node) => node.subnetGroup === subnet && node.role === "behind-gateway")
    .sort((left, right) => left.y - right.y || left.x - right.x);
  assert(members.length === 6, `expected six growing members in ${subnet}`);
  assert(
    new Set(members.map((node) => `${node.x}|${node.y}`)).size === members.length &&
      new Set(members.map((node) => node.y)).size > 1,
    `server cards in ${subnet} overlap`
  );
  assert(
    new Set(members.map((node) => node.gatewayTree)).size === 1 &&
      members.every((member) => member.parentGateway === "ip:10.42.1.1"),
    `cyan nodes in ${subnet} were not attached to one gateway tree`
  );
}
const expandingZoneCards = expandingGraph.data.filter((node) => node.role === "network-zone");
for (const zone of expandingZoneCards) {
  for (const memberID of zone.members) {
    const member = expandingGraph.data.find((node) => node.id === memberID);
    const size = Array.isArray(member.symbolSize)
      ? member.symbolSize
      : [member.symbolSize, member.symbolSize];
    assert(
      member.x - size[0] / 2 >= zone.layoutBounds.left &&
        member.x + size[0] / 2 <= zone.layoutBounds.right &&
        member.y - size[1] / 2 >= zone.layoutBounds.top &&
        member.y + size[1] / 2 <= zone.layoutBounds.bottom,
      `dense member ${member.id} overflows CIDR card ${zone.subnet}`
    );
  }
}
for (let leftIndex = 0; leftIndex < expandingZoneCards.length; leftIndex += 1) {
  for (let rightIndex = leftIndex + 1; rightIndex < expandingZoneCards.length; rightIndex += 1) {
    const left = expandingZoneCards[leftIndex].layoutBounds;
    const right = expandingZoneCards[rightIndex].layoutBounds;
    assert(
      !(left.left < right.right && left.right > right.left &&
        left.top < right.bottom && left.bottom > right.top),
      `dense CIDR cards ${expandingZoneCards[leftIndex].subnet} and ${expandingZoneCards[rightIndex].subnet} overlap`
    );
  }
}
assert(
  Number.isFinite(expandingGraph.zoom) && expandingGraph.zoom >= 1 &&
    expandingGraph.nodeScaleRatio === 0,
  "dense topology did not expose a bounded initial zoom"
);
const expandingGateways = expandingGraph.data.filter((node) => node.isGateway);
assert(
  new Set(expandingGateways.map((gateway) => gateway.x)).size === 1,
  "new servers moved gateways out of the transit column"
);
const firstExpandingGateway = expandingGraph.data.find((node) => node.id === "ip:10.42.1.1");
const firstGatewayTreeMembers = expandingGraph.data.filter((node) =>
  node.role === "behind-gateway" &&
  node.gatewayTree === firstExpandingGateway.gatewayTree
);
const treeMinX = Math.min(...firstGatewayTreeMembers.map((node) => node.x));
const treeMaxX = Math.max(...firstGatewayTreeMembers.map((node) => node.x));
assert(
  firstExpandingGateway.x < treeMinX &&
    firstExpandingGateway.x < treeMaxX,
  "gateway is not visibly left of its routed CIDR cards"
);

assert(
  option.legend.type === "scroll" &&
    option.legend.data.join("|") === "Workstation|External agent|Company public|Gateway|Network zone|Server|Internet endpoint",
  "responsive legend must expose the documentation topology classes"
);
assert(option.graphic.filter((item) => item.type === "rect").length >= 3, "routing section containers must be visible");
assert(panel.targets[0].expr.includes("gateway_ip") && panel.targets[0].expr.includes("source_company_public") && panel.targets[10].expr.includes("inferred_path") && panel.targets[12].expr.includes("gateway_info") && panel.targets[13].expr.includes("agent_info"), "dashboard queries omit route, company network, or host identity data");
const targetsByRef = new Map(panel.targets.map((target) => [target.refId, target]));
assert(
  panel.gridPos.h === 24 && panel.title === "Infrastructure routing and workstation access" &&
    targetsByRef.get("W").expr.includes("dnsnetscapeatlas_discovery_enabled") &&
    targetsByRef.get("X").expr.includes("dnsnetscapeatlas_snapshot_timestamp_seconds") &&
    targetsByRef.get("Y").expr.includes("dnsnetscapeatlas_site_probe_reachable") &&
    targetsByRef.get("Z").expr.includes("dnsnetscapeatlas_tcp_probe_success") &&
    targetsByRef.get("AA").expr.includes("dnsnetscapeatlas_discovery_timestamp_seconds") &&
    ["url", "path", "resolver", "resolver_address"].every((label) =>
      targetsByRef.get("Y").expr.includes(label)
    ) &&
    targetsByRef.get("Z").expr.includes("error_class") &&
    ["W", "Y", "Z", "AA"].every((refId) => targetsByRef.get(refId).expr.includes("pc|workstation|desktop|client")),
  "dashboard does not provision the workstation vantage, freshness, and read-only reachability evidence"
);
assert(
  ["C", "D", "E", "F", "G", "H", "I", "J", "N"].every((refId) =>
    targetsByRef.get(refId).expr.includes('host=~"${host:pipe}"')
  ) &&
    targetsByRef.get("M").expr.includes('observer=~"${host:pipe}"'),
  "selected Host filter does not remove unrelated agents and gateways from the map"
);
assert(
  ["A", "B"].every((refId) =>
    targetsByRef.get(refId).expr.includes("observer_name") &&
    targetsByRef.get(refId).expr.includes("source_id") &&
    targetsByRef.get(refId).expr.includes("target_id")
  ) &&
    ["K", "L"].every((refId) =>
      targetsByRef.get(refId).expr.includes("observer_name") &&
      targetsByRef.get(refId).expr.includes("source_id") &&
      targetsByRef.get(refId).expr.includes("via_id") &&
      targetsByRef.get(refId).expr.includes("target_id")
    ) &&
    targetsByRef.get("M").expr.includes("observer_name") &&
    ["C", "D", "E", "F", "G", "H", "I", "J", "N", "O", "P", "Q", "R", "S", "T", "U", "V", "W", "X", "Y", "Z", "AA"].every((refId) =>
      targetsByRef.get(refId).expr.includes("host_name")
    ),
  "dashboard queries drop stable endpoint IDs or display-only host_name labels"
);
const freshAgentsPanel = dashboard.panels.find((candidate) => candidate.id === 1);
const interfacePanel = dashboard.panels.find((candidate) => candidate.id === 8);
const listenerPanel = dashboard.panels.find((candidate) => candidate.id === 9);
const machinePanel = dashboard.panels.find((candidate) => candidate.id === 11);
const linkSpeedPanel = dashboard.panels.find((candidate) => candidate.id === 12);
assert(
  freshAgentsPanel.targets[0].expr.includes("< 180") &&
    interfacePanel.targets[0].expr.includes('host=~"${host:pipe}"') &&
    listenerPanel.targets[0].expr.includes('host=~"${host:pipe}"') &&
    machinePanel?.targets.some((target) => target.expr.includes("dnsnetscapeatlas_host_hardware_info")) &&
    machinePanel?.targets.some((target) => target.expr.includes("dnsnetscapeatlas_host_uptime_seconds")) &&
    linkSpeedPanel?.targets.some((target) => target.expr.includes("dnsnetscapeatlas_network_interface_speed_bits_per_second")) &&
    dashboard.panels.every((dashboardPanel) =>
      (dashboardPanel.targets ?? []).every((target) =>
        !target.expr?.includes("${host:regex}")
      )
    ),
  "three-minute freshness window or host filtering is inconsistent outside the map"
);

const repeatedGraph = new Function("context", panel.options.getOption)(context).series[0];
assert(
  JSON.stringify(graph.data.map(({ id, x, y }) => ({ id, x, y }))) === JSON.stringify(repeatedGraph.data.map(({ id, x, y }) => ({ id, x, y }))),
  "node positions changed for identical data"
);

const duplicateNameHosts = [
  {
    ip: "10.77.1.10", host: "node-a", host_name: "shared-hostname",
    zone: "internal", interface: "eth0", cidr: "10.77.1.10/24",
    subnet: "10.77.1.0/24", company_public: "false", Value: 1,
  },
  {
    ip: "10.77.1.11", host: "node-b", host_name: "shared-hostname",
    zone: "internal", interface: "eth0", cidr: "10.77.1.11/24",
    subnet: "10.77.1.0/24", company_public: "false", Value: 1,
  },
  {
    ip: "10.77.1.99", host: "node-a", host_name: "shared-hostname",
    zone: "internal", interface: "lo", cidr: "10.77.1.99/32",
    subnet: "10.77.1.99/32", company_public: "false", Value: 1,
  },
  {
    ip: "10.77.1.99", host: "node-b", host_name: "shared-hostname",
    zone: "internal", interface: "lo", cidr: "10.77.1.99/32",
    subnet: "10.77.1.99/32", company_public: "false", Value: 1,
  },
];
const duplicateNameFlows = [
  flow({
    observer: "node-a", observer_name: "shared-hostname",
    source_id: "node-a", source_host: "shared-hostname", source_ip: "10.77.1.10",
    target_id: "node-b", target_host: "shared-hostname", target_ip: "10.77.1.11",
    target_port: "8443",
  }),
  flow({
    observer: "node-a", observer_name: "shared-hostname",
    source_id: "node-a", source_host: "shared-hostname", source_ip: "10.77.1.99",
    target_id: "node-b", target_host: "shared-hostname", target_ip: "10.77.1.99",
    target_port: "9443",
  }),
];
const duplicateNameContext = {
  ...context,
  panel: {
    ...context.panel,
    data: {
      series: [
        frame("A", duplicateNameFlows),
        frame("B", duplicateNameFlows.map((row) => ({ ...row, Value: 1024 }))),
        frame("C", duplicateNameHosts),
        frame("N", duplicateNameHosts.map((row) => ({
          host: row.host,
          host_id: row.host,
          host_name: row.host_name,
          zone: row.zone,
          Value: 1,
        }))),
      ],
    },
  },
};
const duplicateNameGraph = new Function("context", panel.options.getOption)(duplicateNameContext).series[0];
const duplicateNameNodes = duplicateNameGraph.data.filter((node) =>
  node.id === "host:node-a" || node.id === "host:node-b"
);
assert(
  duplicateNameNodes.length === 2 &&
    duplicateNameNodes.every((node) => node.displayName === "shared-hostname"),
  "duplicate host_name labels collapsed stable host identities"
);
assert(
  duplicateNameGraph.links.some((link) =>
    link.kind === "direct" &&
    link.source === "host:node-a" &&
    link.target === "host:node-b"
  ),
  "flow between stable hosts with a duplicate display hostname was lost"
);
assert(
  JSON.stringify(duplicateNameGraph.data.map(({ id, x, y }) => ({ id, x, y }))) ===
    JSON.stringify(new Function("context", panel.options.getOption)(duplicateNameContext).series[0].data.map(({ id, x, y }) => ({ id, x, y }))),
  "duplicate-host topology is not deterministic"
);

console.log(`network map: ${graph.data.length} nodes, ${directLinks.length} grouped arrows, ${inferredLinks.length} inferred segments`);
