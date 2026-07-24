const INTERNAL_COLORS = [
  "#3BA272",
  "#2F8F83",
  "#4C78A8",
  "#7A6AC8",
  "#5B8C5A",
  "#2E8BC0",
];

const frames = context.panel.data.series ?? [];
const isDark = context.grafana.theme?.isDark ?? true;
const textColor = isDark ? "#D8D9DA" : "#24292F";
const mutedColor = isDark ? "#A6A8AB" : "#57606A";
const panelColor = isDark ? "rgba(24, 27, 31, 0.92)" : "rgba(255, 255, 255, 0.94)";
const chartWidth = context.panel.chart?.getWidth?.() ?? 1400;
const chartHeight = context.panel.chart?.getHeight?.() ?? 680;
const maxVisibleUnmanagedExternal = Math.max(
  6,
  Math.min(12, Math.floor((chartWidth - 180) / 115))
);

function fieldValue(field, index) {
  if (!field?.values) {
    return undefined;
  }
  if (typeof field.values.get === "function") {
    return field.values.get(index);
  }
  return field.values[index];
}

function frameLength(frame) {
  if (Number.isFinite(frame.length)) {
    return frame.length;
  }
  return frame.fields.reduce((length, field) => {
    const values = field.values;
    return Math.max(length, values?.length ?? values?.buffer?.length ?? 0);
  }, 0);
}

function hasField(frame, name) {
  const wanted = name.toLowerCase();
  return frame.fields.some((field) => field.name.toLowerCase() === wanted);
}

function rowsFrom(frame) {
  const rows = [];
  for (let index = 0; index < frameLength(frame); index += 1) {
    const row = {};
    for (const field of frame.fields) {
      Object.assign(row, field.labels ?? {});
      const value = fieldValue(field, index);
      row[field.name] = value;
      if (field.type === "number" && field.name.toLowerCase() !== "time") {
        row.__value = value;
      }
    }
    rows.push(row);
  }
  return rows;
}

function rowsFor(refId, identifyingField) {
  const selected = frames.filter((frame) =>
    frame.refId === refId || (!frame.refId && hasField(frame, identifyingField))
  );
  return selected.flatMap(rowsFrom);
}

function cell(row, name) {
  const wanted = name.toLowerCase();
  const key = Object.keys(row).find((candidate) => candidate.toLowerCase() === wanted);
  return key ? row[key] : undefined;
}

function text(value, fallback = "unknown") {
  const normalized = String(value ?? "").trim();
  return normalized || fallback;
}

function number(value) {
  const parsed = Number(value ?? 0);
  return Number.isFinite(parsed) ? parsed : 0;
}

function escapeHtml(value) {
  return text(value).replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#039;",
  })[character]);
}

function endpointHostname(value, ip) {
  const hostname = text(value, "").replace(/\.$/, "");
  if (!hostname || hostname === ip || hostname === `ip:${ip}` || hostname.toLowerCase() === "unknown") {
    return "";
  }
  return hostname;
}

function isInternalIP(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length === 4 && parts.every((part) => Number.isInteger(part) && part >= 0 && part <= 255)) {
    return parts[0] === 10 ||
      (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
      (parts[0] === 192 && parts[1] === 168) ||
      (parts[0] === 169 && parts[1] === 254);
  }
  const lower = ip.toLowerCase();
  return lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("fe8") ||
    lower.startsWith("fe9") || lower.startsWith("fea") || lower.startsWith("feb");
}

function normalizeZone(value, ip = "") {
  const zone = text(value, "").toLowerCase().replace(/-/g, "_");
  if (zone === "internal" || zone === "corporate" || zone === "private") {
    return "internal";
  }
  if (zone === "mixed") {
    return "mixed";
  }
  if (zone === "external" || zone === "company_public" || zone === "public") {
    return "external";
  }
  return isInternalIP(ip) ? "internal" : "external";
}

function formatBytes(value) {
  let amount = number(value);
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let unit = 0;
  while (amount >= 1024 && unit < units.length - 1) {
    amount /= 1024;
    unit += 1;
  }
  const digits = amount >= 100 || unit === 0 ? 0 : 1;
  return `${amount.toFixed(digits)} ${units[unit]}`;
}

function formatBitRate(value) {
  let amount = number(value);
  const units = ["b/s", "Kb/s", "Mb/s", "Gb/s", "Tb/s"];
  let unit = 0;
  while (amount >= 1000 && unit < units.length - 1) {
    amount /= 1000;
    unit += 1;
  }
  const digits = amount >= 100 || unit === 0 ? 0 : 1;
  return `${amount.toFixed(digits)} ${units[unit]}`;
}

function hashIndex(value, length) {
  let hash = 0;
  for (let index = 0; index < value.length; index += 1) {
    hash = ((hash << 5) - hash + value.charCodeAt(index)) | 0;
  }
  return Math.abs(hash) % length;
}

function metricKey(row, names) {
  return names.map((name) => text(cell(row, name), "")).join("\u001f");
}

function isTrue(value) {
  return ["1", "true", "yes"].includes(text(value, "").toLowerCase());
}

function ipv4Number(value) {
  const parts = String(value).trim().split(".");
  if (parts.length !== 4) {
    return null;
  }
  let result = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) {
      return null;
    }
    const number = Number(part);
    if (!Number.isInteger(number) || number < 0 || number > 255) {
      return null;
    }
    result = result * 256 + number;
  }
  return result;
}

function ipv4CIDRContains(cidr, ip) {
  const [network, prefixText] = text(cidr, "").split("/");
  const prefix = Number(prefixText);
  const networkNumber = ipv4Number(network);
  const ipNumber = ipv4Number(ip);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32 || networkNumber === null || ipNumber === null) {
    return false;
  }
  const mask = prefix === 0 ? 0 : 0xFFFFFFFF - (2 ** (32 - prefix) - 1);
  return (networkNumber & mask) === (ipNumber & mask);
}

function isContainerBridge(name) {
  return /^(docker|br-|veth|virbr|cni|flannel|weave|kube|podman)/.test(String(name).toLowerCase());
}

function isAnonymousEndpoint(hostname, ip) {
  const normalized = text(hostname, "").toLowerCase();
  return !normalized || normalized === ip.toLowerCase() || normalized === `ip:${ip}` || normalized === "unknown";
}

const hostsByName = new Map();
const hostsByIP = new Map();

function ensureHost(hostname) {
  const rawName = text(hostname, "");
  if (!rawName) {
    return null;
  }
  const key = rawName.toLowerCase();
  let host = hostsByName.get(key);
  if (!host) {
    host = {
      key,
      hostname: rawName,
      displayName: rawName,
      addresses: [],
      interfaces: new Map(),
      listeners: [],
      disks: new Map(),
      zone: "",
      system: {},
      memoryTotal: 0,
      memoryAvailable: 0,
    };
    hostsByName.set(key, host);
  }
  return host;
}

for (const row of rowsFor("C", "ip")) {
  const ip = text(cell(row, "ip"), "");
  const host = ensureHost(cell(row, "host"));
  if (!ip || !host) {
    continue;
  }
  const item = {
    ip,
    cidr: text(cell(row, "cidr"), ip),
    subnet: text(cell(row, "subnet"), isInternalIP(ip) ? "private" : ""),
    zone: normalizeZone(cell(row, "zone"), ip),
    interface: text(cell(row, "interface"), "unknown"),
    companyPublic: isTrue(cell(row, "company_public")),
  };
  host.addresses.push(item);
  hostsByIP.set(ip, host);
}

for (const row of rowsFor("D", "os_name")) {
  const host = ensureHost(cell(row, "host"));
  if (!host) {
    continue;
  }
  host.system = {
    osName: text(cell(row, "os_name"), ""),
    osVersion: text(cell(row, "os_version"), ""),
    kernel: text(cell(row, "kernel"), ""),
    architecture: text(cell(row, "architecture"), ""),
  };
}

for (const row of rowsFor("E", "host")) {
  const host = ensureHost(cell(row, "host"));
  if (host) {
    host.memoryTotal = Math.max(host.memoryTotal, number(row.__value));
  }
}

for (const row of rowsFor("F", "host")) {
  const host = ensureHost(cell(row, "host"));
  if (host) {
    host.memoryAvailable = Math.max(host.memoryAvailable, number(row.__value));
  }
}

for (const row of rowsFor("G", "mount_point")) {
  const host = ensureHost(cell(row, "host"));
  if (!host) {
    continue;
  }
  const key = metricKey(row, ["device", "mount_point", "filesystem"]);
  host.disks.set(key, {
    device: text(cell(row, "device")),
    mountPoint: text(cell(row, "mount_point")),
    filesystem: text(cell(row, "filesystem")),
    total: number(row.__value),
    available: 0,
  });
}

for (const row of rowsFor("H", "mount_point")) {
  const host = ensureHost(cell(row, "host"));
  if (!host) {
    continue;
  }
  const key = metricKey(row, ["device", "mount_point", "filesystem"]);
  const disk = host.disks.get(key) ?? {
    device: text(cell(row, "device")),
    mountPoint: text(cell(row, "mount_point")),
    filesystem: text(cell(row, "filesystem")),
    total: 0,
    available: 0,
  };
  disk.available = number(row.__value);
  host.disks.set(key, disk);
}

for (const row of rowsFor("I", "interface")) {
  const host = ensureHost(cell(row, "host"));
  if (!host) {
    continue;
  }
  const name = text(cell(row, "interface"));
  host.interfaces.set(name, {
    name,
    macAddress: text(cell(row, "mac_address"), ""),
    mtu: text(cell(row, "mtu"), ""),
    flags: text(cell(row, "flags"), ""),
  });
}

for (const row of rowsFor("J", "port")) {
  const host = ensureHost(cell(row, "host"));
  if (!host) {
    continue;
  }
  host.listeners.push({
    protocol: text(cell(row, "protocol")).toLowerCase(),
    port: text(cell(row, "port")),
    process: text(cell(row, "process"), "unknown"),
    bindIP: text(cell(row, "bind_ip"), "0.0.0.0"),
  });
}

function choosePrimaryAddress(host, zone) {
  return [...host.addresses].sort((left, right) => {
    if (zone === "mixed") {
      const leftExternal = left.zone === "external" ? 0 : 1;
      const rightExternal = right.zone === "external" ? 0 : 1;
      if (leftExternal !== rightExternal) {
        return leftExternal - rightExternal;
      }
    }
    const leftVirtual = /^(docker|br-|veth|virbr|tun|tap)/.test(left.interface) ? 1 : 0;
    const rightVirtual = /^(docker|br-|veth|virbr|tun|tap)/.test(right.interface) ? 1 : 0;
    if (leftVirtual !== rightVirtual) {
      return leftVirtual - rightVirtual;
    }
    const leftIPv6 = left.ip.includes(":") ? 1 : 0;
    const rightIPv6 = right.ip.includes(":") ? 1 : 0;
    return leftIPv6 - rightIPv6 || left.ip.localeCompare(right.ip);
  })[0];
}

for (const host of hostsByName.values()) {
  const zones = new Set(host.addresses.map((address) => address.zone));
  host.companyPublic = host.addresses.some((address) => address.companyPublic);
  host.hasExternalAddress = host.addresses.some((address) => address.zone === "external");
  host.zone = zones.has("internal") && zones.has("external")
    ? "mixed"
    : zones.has("external") ? "external" : "internal";
  host.primaryAddress = choosePrimaryAddress(host, host.zone);
}

const nodesByID = new Map();

function nodeColor(zone, subnet) {
  if (zone === "external") {
    return "#D95F59";
  }
  if (zone === "mixed") {
    return "#E0A72E";
  }
  return INTERNAL_COLORS[hashIndex(subnet || "private", INTERNAL_COLORS.length)];
}

function ensureHostNode(host) {
  const id = `host:${host.key}`;
  if (!nodesByID.has(id)) {
    const primary = host.primaryAddress ?? host.addresses[0] ?? {};
    nodesByID.set(id, {
      id,
      name: host.displayName,
      displayName: host.displayName,
      hostname: host.hostname,
      ip: primary.ip ?? "",
      subnet: primary.subnet || "private",
      zone: host.zone,
      companyPublic: host.companyPublic,
      category: host.zone === "internal" ? 0 : host.zone === "external" ? 1 : 2,
      symbolSize: 52,
      itemStyle: {
        color: nodeColor(host.zone, primary.subnet),
        borderColor: isDark ? "#101317" : "#FFFFFF",
        borderWidth: 2,
      },
      host,
      incoming: 0,
      outgoing: 0,
    });
  }
  const node = nodesByID.get(id);
  node.companyPublic = host.companyPublic;
  return node;
}

function ensureEndpointNode(ip, hostname, zone, subnet, observer = "", isLocal = false, companyPublic = false) {
  const observerHost = hostsByName.get(text(observer, "").toLowerCase());
  if (isLocal && observerHost) {
    return ensureHostNode(observerHost);
  }

  // Old agents have no source_local/target_local labels. A private address inside
  // the observer's Docker bridge is still a local container endpoint, not a host.
  if (observerHost && isAnonymousEndpoint(hostname, ip) && observerHost.addresses.some((address) =>
    isContainerBridge(address.interface) && ipv4CIDRContains(address.cidr, ip)
  )) {
    return ensureHostNode(observerHost);
  }

  const knownHost = hostsByIP.get(ip) ?? hostsByName.get(text(hostname, "").toLowerCase());
  if (knownHost) {
    knownHost.companyPublic = knownHost.companyPublic || companyPublic;
    return ensureHostNode(knownHost);
  }
  const id = `ip:${ip}`;
  if (!nodesByID.has(id)) {
    const cleanHostname = endpointHostname(hostname, ip);
    const normalizedZone = normalizeZone(zone, ip);
    const normalizedSubnet = text(subnet, normalizedZone === "internal" ? "private" : "");
    nodesByID.set(id, {
      id,
      name: cleanHostname || ip,
      displayName: cleanHostname || ip,
      hostname: cleanHostname,
      ip,
      subnet: normalizedSubnet,
      zone: normalizedZone,
      companyPublic,
      category: normalizedZone === "internal" ? 0 : normalizedZone === "external" ? 1 : 2,
      symbolSize: 34,
      itemStyle: {
        color: nodeColor(normalizedZone, normalizedSubnet),
        borderColor: isDark ? "#101317" : "#FFFFFF",
        borderWidth: 2,
      },
      incoming: 0,
      outgoing: 0,
    });
  }
  const node = nodesByID.get(id);
  node.companyPublic = node.companyPublic || companyPublic;
  return node;
}

for (const host of hostsByName.values()) {
  if (host.addresses.length > 0) {
    ensureHostNode(host);
  }
}

const flowLabelNames = [
  "observer", "source_host", "source_ip", "source_company_public", "source_local", "source_zone", "source_subnet", "source_process",
  "target_host", "target_ip", "target_company_public", "target_local", "target_zone", "target_subnet", "target_process", "protocol", "target_port",
  "gateway_host", "gateway_ip", "gateway_zone", "gateway_subnet", "gateway_interface",
];
const transmitByFlow = new Map();
for (const row of rowsFor("B", "source_ip")) {
  transmitByFlow.set(metricKey(row, flowLabelNames), number(row.__value));
}

const directionalFlows = new Map();
function recordDirectionalFlow(sourceNode, targetNode, flow) {
  if (sourceNode.id === targetNode.id) {
    return;
  }
  sourceNode.outgoing += 1;
  targetNode.incoming += 1;

  const directionKey = `${sourceNode.id}\u001f${targetNode.id}`;
  let direction = directionalFlows.get(directionKey);
  if (!direction) {
    direction = {
      source: sourceNode.id,
      target: targetNode.id,
      details: new Map(),
    };
    directionalFlows.set(directionKey, direction);
  }
  const { protocol, targetPort, sourceProcess, targetProcess, observer, active, transmitBPS, gatewayIP, gatewayInterface } = flow;
  const detailKey = [protocol, targetPort, sourceProcess, targetProcess].join("\u001f");
  let detail = direction.details.get(detailKey);
  if (!detail) {
    detail = {
      protocol,
      targetPort,
      sourceProcesses: new Set(),
      targetProcesses: new Set(),
      observers: new Set(),
      activeByObserver: new Map(),
      transmitByObserver: new Map(),
      gateways: new Set(),
      gatewayInterfaces: new Set(),
    };
    direction.details.set(detailKey, detail);
  }
  detail.sourceProcesses.add(sourceProcess);
  detail.targetProcesses.add(targetProcess);
  detail.observers.add(observer);
  detail.activeByObserver.set(observer, Math.max(detail.activeByObserver.get(observer) ?? 0, active));
  detail.transmitByObserver.set(observer, Math.max(detail.transmitByObserver.get(observer) ?? 0, transmitBPS));
  if (gatewayIP) {
    detail.gateways.add(gatewayIP);
  }
  if (gatewayInterface) {
    detail.gatewayInterfaces.add(gatewayInterface);
  }
}

for (const row of rowsFor("A", "source_ip")) {
  const sourceIP = text(cell(row, "source_ip"), "");
  const targetIP = text(cell(row, "target_ip"), "");
  if (!sourceIP || !targetIP) {
    continue;
  }
  const observer = text(cell(row, "observer"));
  const sourceNode = ensureEndpointNode(
    sourceIP,
    cell(row, "source_host"),
    cell(row, "source_zone"),
    cell(row, "source_subnet"),
    observer,
    isTrue(cell(row, "source_local")),
    isTrue(cell(row, "source_company_public"))
  );
  const targetNode = ensureEndpointNode(
    targetIP,
    cell(row, "target_host"),
    cell(row, "target_zone"),
    cell(row, "target_subnet"),
    observer,
    isTrue(cell(row, "target_local")),
    isTrue(cell(row, "target_company_public"))
  );
  const gatewayIP = text(cell(row, "gateway_ip"), "");
  const gatewayNode = gatewayIP
    ? ensureEndpointNode(
      gatewayIP,
      cell(row, "gateway_host"),
      cell(row, "gateway_zone"),
      cell(row, "gateway_subnet")
    )
    : null;
  const flow = {
    protocol: text(cell(row, "protocol")).toLowerCase(),
    targetPort: text(cell(row, "target_port")),
    sourceProcess: text(cell(row, "source_process"), "unknown"),
    targetProcess: text(cell(row, "target_process"), "unknown"),
    observer,
    active: number(row.__value),
    transmitBPS: transmitByFlow.get(metricKey(row, flowLabelNames)) ?? 0,
    gatewayIP,
    gatewayInterface: text(cell(row, "gateway_interface"), ""),
  };
  if (gatewayNode && gatewayNode.id !== sourceNode.id && gatewayNode.id !== targetNode.id) {
    recordDirectionalFlow(sourceNode, gatewayNode, flow);
    recordDirectionalFlow(gatewayNode, targetNode, flow);
  } else {
    recordDirectionalFlow(sourceNode, targetNode, flow);
  }
}

function directLineStyle(active, transmitBPS) {
  return {
    color: active > 0 ? "#4CAF50" : "#8A94A6",
    opacity: active > 0 ? 0.9 : 0.42,
    type: active > 0 ? "solid" : "dashed",
    width: Math.min(5, 1.4 + Math.log2(active + 1) + Math.log10(transmitBPS + 1) / 3),
  };
}

let links = [];
for (const direction of directionalFlows.values()) {
  const details = [...direction.details.values()].map((detail) => ({
    protocol: detail.protocol,
    targetPort: detail.targetPort,
    sourceProcesses: [...detail.sourceProcesses].sort(),
    targetProcesses: [...detail.targetProcesses].sort(),
    observers: [...detail.observers].sort(),
    gateways: [...detail.gateways].sort(),
    gatewayInterfaces: [...detail.gatewayInterfaces].sort(),
    active: Math.max(0, ...detail.activeByObserver.values()),
    transmitBPS: Math.max(0, ...detail.transmitByObserver.values()),
  })).sort((left, right) =>
    left.protocol.localeCompare(right.protocol) ||
    Number(left.targetPort) - Number(right.targetPort)
  );
  const active = details.reduce((sum, detail) => sum + detail.active, 0);
  const transmitBPS = details.reduce((sum, detail) => sum + detail.transmitBPS, 0);
  links.push({
    id: `direct:${direction.source}:${direction.target}`,
    kind: "direct",
    source: direction.source,
    target: direction.target,
    details,
    active,
    transmitBPS,
    label: details.length === 1
      ? `${details[0].protocol}:${details[0].targetPort}`
      : `${details.length} flows`,
    lineStyle: directLineStyle(active, transmitBPS),
  });
}

const pathLabelNames = [
  "observer", "path_id", "source_host", "source_ip", "source_zone", "source_subnet",
  "via_host", "via_ingress_ip", "via_egress_ip", "via_zone", "via_subnet",
  "target_host", "target_ip", "target_zone", "target_subnet", "process", "confidence",
  "ingress_protocol", "ingress_port", "egress_protocol", "egress_port",
];
const transmitByPath = new Map();
for (const row of rowsFor("L", "path_id")) {
  transmitByPath.set(metricKey(row, pathLabelNames), number(row.__value));
}

for (const row of rowsFor("K", "path_id")) {
  const pathID = text(cell(row, "path_id"), "");
  if (!pathID) {
    continue;
  }
  const sourceNode = ensureEndpointNode(
    text(cell(row, "source_ip"), ""),
    cell(row, "source_host"),
    cell(row, "source_zone"),
    cell(row, "source_subnet")
  );
  const viaIngressIP = text(cell(row, "via_ingress_ip"), "");
  const viaEgressIP = text(cell(row, "via_egress_ip"), viaIngressIP);
  const viaNode = ensureEndpointNode(
    viaIngressIP || viaEgressIP,
    cell(row, "via_host"),
    cell(row, "via_zone"),
    cell(row, "via_subnet")
  );
  const targetNode = ensureEndpointNode(
    text(cell(row, "target_ip"), ""),
    cell(row, "target_host"),
    cell(row, "target_zone"),
    cell(row, "target_subnet")
  );
  const path = {
    pathID,
    observer: text(cell(row, "observer")),
    process: text(cell(row, "process")),
    confidence: text(cell(row, "confidence")),
    sourceNode: sourceNode.id,
    viaNode: viaNode.id,
    targetNode: targetNode.id,
    ingressProtocol: text(cell(row, "ingress_protocol")).toLowerCase(),
    ingressPort: text(cell(row, "ingress_port")),
    egressProtocol: text(cell(row, "egress_protocol")).toLowerCase(),
    egressPort: text(cell(row, "egress_port")),
    active: number(row.__value),
    transmitBPS: transmitByPath.get(metricKey(row, pathLabelNames)) ?? 0,
  };
  const segments = [
    {
      source: sourceNode.id,
      target: viaNode.id,
      protocol: path.ingressProtocol,
      port: path.ingressPort,
      index: 0,
    },
    {
      source: viaNode.id,
      target: targetNode.id,
      protocol: path.egressProtocol,
      port: path.egressPort,
      index: 1,
    },
  ];
  for (const segment of segments) {
    if (segment.source === segment.target) {
      continue;
    }
    links.push({
      id: `path:${pathID}:${segment.index}`,
      kind: "inferred",
      source: segment.source,
      target: segment.target,
      path,
      protocol: segment.protocol,
      targetPort: segment.port,
      active: path.active,
      transmitBPS: path.transmitBPS,
      label: `path ${pathID.slice(0, 6)}`,
      lineStyle: {
        color: "#4C9AFF",
        opacity: path.active > 0 ? 0.82 : 0.5,
        type: "dotted",
        width: path.active > 0 ? 2.5 : 1.5,
      },
    });
  }
}

function mergeStringLists(left, right) {
  return [...new Set([...(left ?? []), ...(right ?? [])])].sort();
}

function compactUnmanagedExternalNodes() {
  const nodeStats = new Map();
  for (const node of nodesByID.values()) {
    nodeStats.set(node.id, { active: 0, transmitBPS: 0, degree: 0 });
  }
  for (const link of links) {
    for (const nodeID of [link.source, link.target]) {
      const stats = nodeStats.get(nodeID);
      if (!stats) {
        continue;
      }
      stats.active += number(link.active);
      stats.transmitBPS += number(link.transmitBPS);
      stats.degree += 1;
    }
  }

  const candidates = [...nodesByID.values()]
    .filter((node) => !node.host && node.zone === "external" && !node.companyPublic)
    .sort((left, right) => {
      const leftStats = nodeStats.get(left.id);
      const rightStats = nodeStats.get(right.id);
      return rightStats.active - leftStats.active ||
        rightStats.transmitBPS - leftStats.transmitBPS ||
        rightStats.degree - leftStats.degree ||
        left.id.localeCompare(right.id);
    });
  const hidden = candidates.slice(maxVisibleUnmanagedExternal);
  if (!hidden.length) {
    return;
  }

  const hiddenIDs = new Set(hidden.map((node) => node.id));
  const hiddenStats = hidden.reduce((total, node) => {
    const stats = nodeStats.get(node.id);
    total.active += stats.active;
    total.transmitBPS += stats.transmitBPS;
    total.incoming += node.incoming;
    total.outgoing += node.outgoing;
    return total;
  }, { active: 0, transmitBPS: 0, incoming: 0, outgoing: 0 });
  const aggregateID = "aggregate:unmanaged-external";
  const aggregateNode = {
    id: aggregateID,
    name: `Other external (+${hidden.length})`,
    displayName: `Other external (+${hidden.length})`,
    hostname: "",
    ip: "",
    subnet: "",
    zone: "external",
    companyPublic: false,
    category: 1,
    symbolSize: 44,
    itemStyle: {
      color: "#B94A48",
      borderColor: isDark ? "#F08A84" : "#8C2F2B",
      borderWidth: 2,
      borderType: "dashed",
    },
    aggregateExternal: true,
    hiddenCount: hidden.length,
    hiddenActive: hiddenStats.active,
    hiddenTransmitBPS: hiddenStats.transmitBPS,
    hiddenEndpoints: hidden.slice(0, 12).map((node) => node.displayName),
    incoming: hiddenStats.incoming,
    outgoing: hiddenStats.outgoing,
  };
  nodesByID.set(aggregateID, aggregateNode);

  const mergedDirections = new Map();
  const retainedInferred = [];
  for (const link of links) {
    const sourceHidden = hiddenIDs.has(link.source);
    const targetHidden = hiddenIDs.has(link.target);
    if (link.kind === "inferred") {
      if (!sourceHidden && !targetHidden) {
        retainedInferred.push(link);
      }
      continue;
    }

    const source = sourceHidden ? aggregateID : link.source;
    const target = targetHidden ? aggregateID : link.target;
    if (source === target) {
      continue;
    }
    const key = `${source}\u001f${target}`;
    let merged = mergedDirections.get(key);
    if (!merged) {
      merged = {
        id: `direct:${source}:${target}`,
        kind: "direct",
        source,
        target,
        detailsByKey: new Map(),
        active: 0,
        transmitBPS: 0,
      };
      mergedDirections.set(key, merged);
    }
    merged.active += number(link.active);
    merged.transmitBPS += number(link.transmitBPS);
    for (const detail of link.details) {
      const detailKey = [
        detail.protocol,
        detail.targetPort,
        detail.sourceProcesses.join(","),
        detail.targetProcesses.join(","),
      ].join("\u001f");
      const existing = merged.detailsByKey.get(detailKey);
      if (!existing) {
        merged.detailsByKey.set(detailKey, {
          ...detail,
          sourceProcesses: [...detail.sourceProcesses],
          targetProcesses: [...detail.targetProcesses],
          observers: [...detail.observers],
          gateways: [...detail.gateways],
          gatewayInterfaces: [...detail.gatewayInterfaces],
        });
        continue;
      }
      existing.active += number(detail.active);
      existing.transmitBPS += number(detail.transmitBPS);
      existing.sourceProcesses = mergeStringLists(existing.sourceProcesses, detail.sourceProcesses);
      existing.targetProcesses = mergeStringLists(existing.targetProcesses, detail.targetProcesses);
      existing.observers = mergeStringLists(existing.observers, detail.observers);
      existing.gateways = mergeStringLists(existing.gateways, detail.gateways);
      existing.gatewayInterfaces = mergeStringLists(existing.gatewayInterfaces, detail.gatewayInterfaces);
    }
  }

  const compactedDirect = [...mergedDirections.values()].map((merged) => {
    const details = [...merged.detailsByKey.values()].sort((left, right) =>
      left.protocol.localeCompare(right.protocol) ||
      Number(left.targetPort) - Number(right.targetPort)
    );
    return {
      id: merged.id,
      kind: merged.kind,
      source: merged.source,
      target: merged.target,
      details,
      active: merged.active,
      transmitBPS: merged.transmitBPS,
      label: details.length === 1
        ? `${details[0].protocol}:${details[0].targetPort}`
        : `${details.length} flows`,
      lineStyle: directLineStyle(merged.active, merged.transmitBPS),
    };
  });
  links = [...compactedDirect, ...retainedInferred];

  for (const node of hidden) {
    nodesByID.delete(node.id);
  }
}

compactUnmanagedExternalNodes();

const directedLinks = new Map();
for (const link of links) {
  const key = `${link.source}\u001f${link.target}`;
  const group = directedLinks.get(key) ?? [];
  group.push(link);
  directedLinks.set(key, group);
}
for (const group of directedLinks.values()) {
  group.sort((left, right) =>
    (left.kind === right.kind ? 0 : left.kind === "direct" ? -1 : 1) ||
    left.id.localeCompare(right.id)
  );
  const reverseExists = links.some((candidate) =>
    candidate.source === group[0].target && candidate.target === group[0].source
  );
  group.forEach((link, index) => {
    if (link.source === link.target) {
      link.lineStyle.curveness = 0.35 + index * 0.12;
      return;
    }
    if (group.length === 1 && !reverseExists) {
      link.lineStyle.curveness = 0;
      return;
    }
    link.lineStyle.curveness = 0.13 + index * 0.17;
  });
}

const nodes = [...nodesByID.values()].sort((left, right) => left.id.localeCompare(right.id));

function applyNodeLabel(node) {
  node.label = {
    ...(node.label ?? {}),
    show: Boolean(node.host || node.zone !== "external" || node.companyPublic || node.aggregateExternal),
    position: "bottom",
  };
}

function positionGrid(items, centerX, centerY, width, rowSpacing) {
  if (!items.length) {
    return;
  }
  const columns = Math.min(6, Math.max(1, Math.ceil(Math.sqrt(items.length * 1.8))));
  const rows = Math.ceil(items.length / columns);
  items.forEach((node, index) => {
    const column = index % columns;
    const row = Math.floor(index / columns);
    node.x = centerX + (column - (columns - 1) / 2) * width;
    node.y = centerY + (row - (rows - 1) / 2) * rowSpacing;
    applyNodeLabel(node);
  });
}

function positionRow(items, centerY, maxSpacing = 220) {
  const sorted = [...items].sort((left, right) => left.id.localeCompare(right.id));
  const spacing = sorted.length < 2 ? 0 : Math.max(105, Math.min(maxSpacing, 1440 / (sorted.length - 1)));
  sorted.forEach((node, index) => {
    node.x = (index - (sorted.length - 1) / 2) * spacing;
    node.y = centerY;
    applyNodeLabel(node);
  });
}

const unmanagedExternalNodes = nodes.filter((node) => !node.host && node.zone === "external" && !node.companyPublic);
const hostingAgentNodes = nodes.filter((node) => node.host && node.host.hasExternalAddress && !node.companyPublic);
const companyPublicNodes = nodes.filter((node) => node.companyPublic);
const assignedToUpperTier = new Set([
  ...unmanagedExternalNodes,
  ...hostingAgentNodes,
  ...companyPublicNodes,
].map((node) => node.id));
const localNodes = nodes.filter((node) => !assignedToUpperTier.has(node.id));

for (const node of unmanagedExternalNodes) {
  node.tier = "unmanaged-external";
}
for (const node of hostingAgentNodes) {
  node.tier = "hosting-agent";
}
for (const node of companyPublicNodes) {
  node.tier = "company-public";
}
for (const node of localNodes) {
  node.tier = "local";
}

positionRow(unmanagedExternalNodes, -620, 190);
positionRow(hostingAgentNodes, -310, 210);
positionRow(companyPublicNodes, 0, 210);

const localGroups = new Map();
for (const node of localNodes) {
  const group = localGroups.get(node.subnet || "private") ?? [];
  group.push(node);
  localGroups.set(node.subnet || "private", group);
}
const sortedLocalGroups = [...localGroups.entries()].sort(([left], [right]) => left.localeCompare(right));
const localGroupColumns = Math.min(4, Math.max(1, Math.ceil(Math.sqrt(sortedLocalGroups.length))));
const localGroupRows = Math.ceil(sortedLocalGroups.length / localGroupColumns);
sortedLocalGroups.forEach(([, group], index) => {
  group.sort((left, right) => left.id.localeCompare(right.id));
  const column = index % localGroupColumns;
  const row = Math.floor(index / localGroupColumns);
  const centerX = (column - (localGroupColumns - 1) / 2) * 500;
  const centerY = 350 + row * 240 - (localGroupRows - 1) * 70;
  positionGrid(group, centerX, centerY, 150, 125);
});

if (!nodes.length) {
  return {
    graphic: {
      type: "text",
      left: "center",
      top: "middle",
      style: {
        text: "No network data for selected filters",
        fill: mutedColor,
        fontSize: 14,
      },
    },
  };
}

function hostTooltip(node) {
  if (node.aggregateExternal) {
    const endpoints = node.hiddenEndpoints.map((endpoint) => escapeHtml(endpoint));
    return [
      `<strong>${escapeHtml(node.displayName)}</strong>`,
      `Hidden endpoints: ${escapeHtml(node.hiddenCount)}`,
      `Active: ${escapeHtml(node.hiddenActive)} | Traffic: ${escapeHtml(formatBitRate(node.hiddenTransmitBPS))}`,
      endpoints.length ? `<br/><strong>Most significant endpoints</strong><br/>${endpoints.join("<br/>")}` : "",
      node.hiddenCount > endpoints.length ? `<br/>+${node.hiddenCount - endpoints.length} more` : "",
    ].filter(Boolean).join("<br/>");
  }
  const host = node.host;
  if (!host) {
    return [
      `<strong>${escapeHtml(node.displayName)}</strong>`,
      `IP: ${escapeHtml(node.ip)}`,
      `Zone: ${escapeHtml(node.zone)}`,
      node.subnet ? `Subnet: ${escapeHtml(node.subnet)}` : "",
    ].filter(Boolean).join("<br/>");
  }
  const interfaces = [...host.interfaces.values()].map((networkInterface) => {
    const addresses = host.addresses
      .filter((address) => address.interface === networkInterface.name)
      .map((address) => address.cidr)
      .join(", ");
    const details = [
      networkInterface.macAddress,
      networkInterface.mtu ? `MTU ${networkInterface.mtu}` : "",
      networkInterface.flags,
    ].filter(Boolean).join(", ");
    return `${escapeHtml(networkInterface.name)}: ${escapeHtml(addresses || "no address")}${details ? ` (${escapeHtml(details)})` : ""}`;
  });
  const listeners = [...host.listeners]
    .sort((left, right) => left.protocol.localeCompare(right.protocol) || Number(left.port) - Number(right.port))
    .slice(0, 20)
    .map((listener) =>
      `${escapeHtml(listener.protocol)}:${escapeHtml(listener.port)} - ${escapeHtml(listener.process)}`
    );
  const disks = [...host.disks.values()].map((disk) => {
    const used = Math.max(0, disk.total - disk.available);
    return `${escapeHtml(disk.mountPoint)}: ${escapeHtml(formatBytes(used))} / ${escapeHtml(formatBytes(disk.total))}`;
  });
  const memoryUsed = Math.max(0, host.memoryTotal - host.memoryAvailable);
  return [
    `<strong>${escapeHtml(host.displayName)}</strong>`,
    `Name: ${escapeHtml(host.hostname)}`,
    `Zone: ${escapeHtml(host.zone)}`,
    host.system.osName
      ? `OS: ${escapeHtml(host.system.osName)} ${escapeHtml(host.system.osVersion)} (${escapeHtml(host.system.architecture)})`
      : "",
    host.system.kernel ? `Kernel: ${escapeHtml(host.system.kernel)}` : "",
    host.memoryTotal
      ? `Memory: ${escapeHtml(formatBytes(memoryUsed))} / ${escapeHtml(formatBytes(host.memoryTotal))} (${escapeHtml(formatBytes(host.memoryAvailable))} available)`
      : "",
    disks.length ? `<br/><strong>Disks</strong><br/>${disks.join("<br/>")}` : "",
    interfaces.length ? `<br/><strong>Interfaces</strong><br/>${interfaces.join("<br/>")}` : "",
    listeners.length ? `<br/><strong>Open ports</strong><br/>${listeners.join("<br/>")}` : "",
    host.listeners.length > listeners.length ? `<br/>+${host.listeners.length - listeners.length} more` : "",
  ].filter(Boolean).join("<br/>");
}

function directLinkTooltip(item) {
  const source = nodesByID.get(item.source);
  const target = nodesByID.get(item.target);
  const rows = item.details.slice(0, 20).map((detail) => {
    const sourceProcess = detail.sourceProcesses.join(", ");
    const targetProcess = detail.targetProcesses.join(", ");
    const processes = sourceProcess || targetProcess
      ? ` | ${escapeHtml(sourceProcess || "unknown")} -> ${escapeHtml(targetProcess || "unknown")}`
      : "";
    const gateways = detail.gateways.length
      ? ` | via ${escapeHtml(detail.gateways.join(", "))}${detail.gatewayInterfaces.length ? ` (${escapeHtml(detail.gatewayInterfaces.join(", "))})` : ""}`
      : "";
    return `${escapeHtml(detail.protocol)}:${escapeHtml(detail.targetPort)} | active ${escapeHtml(detail.active)} | ${escapeHtml(formatBitRate(detail.transmitBPS))}${processes}${gateways}`;
  });
  return [
    `<strong>${escapeHtml(source?.displayName ?? item.source)} &rarr; ${escapeHtml(target?.displayName ?? item.target)}</strong>`,
    `Active: ${escapeHtml(item.active)} | Traffic: ${escapeHtml(formatBitRate(item.transmitBPS))}`,
    "<br/><strong>Protocols / ports</strong>",
    ...rows,
    item.details.length > rows.length ? `+${item.details.length - rows.length} more` : "",
  ].filter(Boolean).join("<br/>");
}

function inferredLinkTooltip(item) {
  const path = item.path;
  const source = nodesByID.get(path.sourceNode);
  const via = nodesByID.get(path.viaNode);
  const target = nodesByID.get(path.targetNode);
  return [
    "<strong>Inferred multi-host path</strong>",
    `${escapeHtml(source?.displayName ?? path.sourceNode)} &rarr; ${escapeHtml(via?.displayName ?? path.viaNode)} &rarr; ${escapeHtml(target?.displayName ?? path.targetNode)}`,
    `Ingress: ${escapeHtml(path.ingressProtocol)}:${escapeHtml(path.ingressPort)}`,
    `Egress: ${escapeHtml(path.egressProtocol)}:${escapeHtml(path.egressPort)}`,
    `Process: ${escapeHtml(path.process)}`,
    `Evidence: ${escapeHtml(path.confidence)}`,
    `Active: ${escapeHtml(path.active)} | Traffic: ${escapeHtml(formatBitRate(path.transmitBPS))}`,
    `Observed by: ${escapeHtml(path.observer)}`,
  ].join("<br/>");
}

const graphTop = 90;
const graphBottom = 50;
const graphHeight = Math.max(240, chartHeight - graphTop - graphBottom);
const tierDividers = [0.25, 0.5, 0.75].map((fraction) => Math.round(graphTop + graphHeight * fraction));

return {
  animation: false,
  legend: {
    top: 4,
    left: 8,
    textStyle: { color: textColor },
    data: ["Internal", "External", "Mixed"],
  },
  graphic: [
    {
      type: "text",
      left: 8,
      top: 48,
      silent: true,
      style: { text: "UNMANAGED EXTERNAL", fill: "#D95F59", fontSize: 11, fontWeight: 600 },
    },
    {
      type: "text",
      left: 8,
      top: tierDividers[0] + 5,
      silent: true,
      style: { text: "HOSTING AGENTS", fill: "#E0A72E", fontSize: 11, fontWeight: 600 },
    },
    {
      type: "text",
      left: 8,
      top: tierDividers[1] + 5,
      silent: true,
      style: { text: "COMPANY PUBLIC AGENTS", fill: "#D8D9DA", fontSize: 11, fontWeight: 600 },
    },
    {
      type: "text",
      left: 8,
      top: tierDividers[2] + 5,
      silent: true,
      style: { text: "LOCAL NETWORKS", fill: "#4CAF50", fontSize: 11, fontWeight: 600 },
    },
    {
      type: "text",
      right: 16,
      top: 8,
      silent: true,
      style: {
        text: "solid: active   dashed: discovered   blue dotted: inferred path",
        fill: mutedColor,
        fontSize: 11,
      },
    },
    ...tierDividers.map((y) => ({
      type: "line",
      silent: true,
      shape: { x1: 0, y1: y, x2: chartWidth, y2: y },
      style: { stroke: isDark ? "#343A40" : "#D0D7DE", lineWidth: 1, lineDash: [6, 6] },
    })),
  ],
  tooltip: {
    trigger: "item",
    confine: true,
    backgroundColor: panelColor,
    borderColor: isDark ? "#48515B" : "#D0D7DE",
    textStyle: { color: textColor, fontSize: 12 },
    formatter: (params) => {
      if (params.dataType === "edge") {
        return params.data.kind === "inferred"
          ? inferredLinkTooltip(params.data)
          : directLinkTooltip(params.data);
      }
      return hostTooltip(params.data);
    },
  },
  series: [
    {
      type: "graph",
      layout: "none",
      left: 60,
      right: 60,
      top: 90,
      bottom: 50,
      roam: true,
      draggable: false,
      scaleLimit: { min: 0.65, max: 6 },
      data: nodes,
      links,
      categories: [
        { name: "Internal", itemStyle: { color: "#3BA272" } },
        { name: "External", itemStyle: { color: "#D95F59" } },
        { name: "Mixed", itemStyle: { color: "#E0A72E" } },
      ],
      edgeSymbol: ["none", "arrow"],
      edgeSymbolSize: [0, 10],
      label: {
        show: true,
        position: "bottom",
        distance: 7,
        color: textColor,
        fontSize: 11,
        formatter: (params) => {
          const node = params.data;
          if (node.aggregateExternal) {
            return `Other external\n+${node.hiddenCount}`;
          }
          if (node.host) {
            return node.displayName;
          }
          return node.ip || node.displayName;
        },
      },
      edgeLabel: {
        show: false,
        color: mutedColor,
        fontSize: 10,
        backgroundColor: panelColor,
        padding: [2, 4],
        borderRadius: 2,
        formatter: (params) =>
          params.data.kind === "direct" && params.data.active > 0 ? params.data.label : "",
      },
      emphasis: {
        focus: "adjacency",
        lineStyle: { opacity: 1, width: 4 },
        label: { show: true },
        edgeLabel: { show: true },
      },
    },
  ],
};
