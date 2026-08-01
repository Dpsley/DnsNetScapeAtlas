const NODE_COLORS = {
  unmanagedExternal: "#D95F59",
  externalAgent: "#E0A72E",
  companyExternal: "#3BA272",
  gateway: "#2979FF",
  behindGateway: "#26C6DA",
};
const EDGE_WIDTH = 1.4;
const GRAPH_SERIES_ID = "dnsnetscapeatlas-network-map";
const NODE_ZLEVEL = 10;
const NODE_Z = 10;
const NODE_Z2 = 1000;

const frames = context.panel.data.series ?? [];
const isDark = context.grafana.theme?.isDark ?? true;
const textColor = isDark ? "#D8D9DA" : "#24292F";
const mutedColor = isDark ? "#A6A8AB" : "#57606A";
const panelColor = isDark ? "rgba(24, 27, 31, 0.92)" : "rgba(255, 255, 255, 0.94)";
const chartWidth = context.panel.chart?.getWidth?.() ?? 1400;
const chartHeight = context.panel.chart?.getHeight?.() ?? 680;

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
      (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) ||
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
  if (zone === "external" || zone === "company_public" || zone === "public") {
    return isInternalIP(ip) ? "internal" : "external";
  }
  if (zone === "mixed") {
    return isInternalIP(ip) ? "internal" : "mixed";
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

function formatDuration(value) {
  let seconds = Math.max(0, number(value));
  const days = Math.floor(seconds / 86400);
  seconds -= days * 86400;
  const hours = Math.floor(seconds / 3600);
  seconds -= hours * 3600;
  const minutes = Math.floor(seconds / 60);
  return [
    days ? `${days}d` : "",
    hours ? `${hours}h` : "",
    minutes ? `${minutes}m` : "",
  ].filter(Boolean).join(" ") || "<1m";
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

function fallbackPrivateSubnet(ip) {
  const parts = String(ip).trim().split(".");
  if (parts.length === 4 && parts.every((part) => /^\d+$/.test(part) && Number(part) >= 0 && Number(part) <= 255)) {
    return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
  }
  return "private";
}

function compareSubnetNames(left, right) {
  const [leftIP, leftPrefixText] = String(left).split("/");
  const [rightIP, rightPrefixText] = String(right).split("/");
  const leftNumber = ipv4Number(leftIP);
  const rightNumber = ipv4Number(rightIP);
  if (leftNumber !== null && rightNumber !== null) {
    const leftPrefix = Number(leftPrefixText);
    const rightPrefix = Number(rightPrefixText);
    return leftNumber - rightNumber ||
      (Number.isFinite(leftPrefix) ? leftPrefix : 129) -
        (Number.isFinite(rightPrefix) ? rightPrefix : 129);
  }
  if (leftNumber !== null) {
    return -1;
  }
  if (rightNumber !== null) {
    return 1;
  }
  return String(left).localeCompare(String(right), undefined, {
    numeric: true,
    sensitivity: "base",
  });
}

function isContainerBridge(name) {
  return /^(docker|br-|veth|virbr|cni|flannel|weave|kube|podman)/.test(String(name).toLowerCase());
}

function isVirtualPlacementInterface(name) {
  const normalized = String(name ?? "").trim().toLowerCase();
  return isContainerBridge(normalized) ||
    /^(tun|tap|wg)\d*/.test(normalized) ||
    /(^|[\s_-])(tun|tap|vpn|wintun|wireguard|tailscale|zerotier|hamachi)([\s_-]|$)/.test(normalized) ||
    normalized.includes("openvpn") ||
    normalized.includes("vethernet") ||
    normalized.includes("hyper-v") ||
    normalized.includes("virtualbox") ||
    normalized.includes("vmware") ||
    normalized.includes("loopback") ||
    normalized.includes("default switch") ||
    normalized.includes("wsl");
}

function isAnonymousEndpoint(hostname, ip) {
  const normalized = text(hostname, "").toLowerCase();
  return !normalized || normalized === ip.toLowerCase() || normalized === `ip:${ip}` || normalized === "unknown";
}

// A hostname is presentation data, not an identity. New agents expose a stable
// `host` label and a separate `host_name`; older agents used the reverse-DNS
// name in `host` and supplied the stable value as `host_id`.
const hostsByIdentity = new Map();
const hostsByIP = new Map();
const identityKeysByAlias = new Map();
const hostMetadataByIdentity = new Map();

function addIdentityAlias(alias, identityKey) {
  const normalizedAlias = text(alias, "").toLowerCase();
  if (!normalizedAlias || !identityKey) {
    return;
  }
  const keys = identityKeysByAlias.get(normalizedAlias) ?? new Set();
  keys.add(identityKey);
  identityKeysByAlias.set(normalizedAlias, keys);
}

function registerHostIP(ip, host) {
  if (!ip || !host) {
    return;
  }
  const hosts = hostsByIP.get(ip) ?? new Map();
  hosts.set(host.key, host);
  hostsByIP.set(ip, hosts);
}

function uniqueHostForIP(ip) {
  const hosts = hostsByIP.get(ip);
  return hosts?.size === 1 ? [...hosts.values()][0] : null;
}

function uniqueIdentityForAlias(alias) {
  const keys = identityKeysByAlias.get(text(alias, "").toLowerCase());
  return keys?.size === 1 ? [...keys][0] : "";
}

for (const row of rowsFor("N", "host_id")) {
  const reportedHost = text(cell(row, "host"), "");
  const hostID = text(cell(row, "host_id"), "");
  const hostName = text(cell(row, "host_name"), "");
  const identity = hostID || reportedHost;
  if (!identity) {
    continue;
  }
  const identityKey = identity.toLowerCase();
  // With old metrics `host` was often the DNS/display name. Keep it as an
  // alias only; a duplicate alias is deliberately not resolvable.
  addIdentityAlias(identity, identityKey);
  addIdentityAlias(reportedHost, identityKey);
  hostMetadataByIdentity.set(identityKey, {
    hostID: identity,
    hostname: hostName || (hostID && reportedHost !== hostID ? reportedHost : ""),
  });
}

function hostForReference(value) {
  const raw = text(value, "");
  if (!raw) {
    return null;
  }
  const normalized = raw.toLowerCase();
  return hostsByIdentity.get(normalized) ??
    hostsByIdentity.get(uniqueIdentityForAlias(normalized)) ??
    null;
}

function ensureHost(hostReference, row = {}) {
  const reportedHost = text(hostReference, "");
  const explicitHostID = text(cell(row, "host_id"), "");
  const explicitHostName = text(cell(row, "host_name"), "");
  const resolvedIdentity = explicitHostID ||
    uniqueIdentityForAlias(reportedHost) ||
    reportedHost;
  if (!resolvedIdentity) {
    return null;
  }
  const key = resolvedIdentity.toLowerCase();
  const metadata = hostMetadataByIdentity.get(key) ?? {};
  let host = hostsByIdentity.get(key);
  if (!host) {
    const hostID = metadata.hostID || resolvedIdentity;
    const hostname = explicitHostName ||
      metadata.hostname ||
      (explicitHostID && reportedHost !== explicitHostID ? reportedHost : "");
    host = {
      key,
      hostID,
      hostname,
      displayName: hostname || hostID,
      addresses: [],
      interfaces: new Map(),
      listeners: [],
      disks: new Map(),
      zone: "",
      system: {},
      hardware: {},
      logicalCPUs: 0,
      uptimeSeconds: 0,
      load: { one: null, five: null, fifteen: null },
      memoryTotal: 0,
      memoryAvailable: 0,
    };
    hostsByIdentity.set(key, host);
  } else if (explicitHostName && !host.hostname) {
    host.hostname = explicitHostName;
    host.displayName = explicitHostName;
  }
  addIdentityAlias(reportedHost, key);
  return host;
}

for (const row of rowsFor("C", "ip")) {
  const ip = text(cell(row, "ip"), "");
  const host = ensureHost(cell(row, "host"), row);
  if (!ip || !host) {
    continue;
  }
  const reportedSubnet = text(
    cell(row, "subnet"),
    isInternalIP(ip) ? "private" : ""
  );
  const item = {
    ip,
    cidr: text(cell(row, "cidr"), ip),
    subnet: reportedSubnet === "private" ? fallbackPrivateSubnet(ip) : reportedSubnet,
    subnetInferred: reportedSubnet === "private",
    zone: normalizeZone(cell(row, "zone"), ip),
    interface: text(cell(row, "interface"), "unknown"),
    companyPublic: isTrue(cell(row, "company_public")),
  };
  host.addresses.push(item);
  registerHostIP(ip, host);
}

for (const row of rowsFor("D", "os_name")) {
  const host = ensureHost(cell(row, "host"), row);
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
  const host = ensureHost(cell(row, "host"), row);
  if (host) {
    host.memoryTotal = Math.max(host.memoryTotal, number(row.__value));
  }
}

for (const row of rowsFor("F", "host")) {
  const host = ensureHost(cell(row, "host"), row);
  if (host) {
    host.memoryAvailable = Math.max(host.memoryAvailable, number(row.__value));
  }
}

for (const row of rowsFor("G", "mount_point")) {
  const host = ensureHost(cell(row, "host"), row);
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
  const host = ensureHost(cell(row, "host"), row);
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
  const host = ensureHost(cell(row, "host"), row);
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
  const host = ensureHost(cell(row, "host"), row);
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

for (const row of rowsFor("O", "cpu_model")) {
  const host = ensureHost(cell(row, "host"), row);
  if (!host) {
    continue;
  }
  host.hardware = {
    cpuModel: text(cell(row, "cpu_model"), ""),
    virtualization: text(cell(row, "virtualization"), ""),
    container: text(cell(row, "container"), ""),
  };
}

for (const row of rowsFor("P", "host")) {
  const host = ensureHost(cell(row, "host"), row);
  if (host) {
    host.logicalCPUs = Math.max(host.logicalCPUs, number(row.__value));
  }
}

for (const row of rowsFor("Q", "host")) {
  const host = ensureHost(cell(row, "host"), row);
  if (host) {
    host.uptimeSeconds = Math.max(host.uptimeSeconds, number(row.__value));
  }
}

for (const [refId, loadKey] of [["R", "one"], ["S", "five"], ["T", "fifteen"]]) {
  for (const row of rowsFor(refId, "host")) {
    const host = ensureHost(cell(row, "host"), row);
    if (host) {
      host.load[loadKey] = number(row.__value);
    }
  }
}

for (const row of rowsFor("U", "link_state")) {
  const host = ensureHost(cell(row, "host"), row);
  if (!host) {
    continue;
  }
  const name = text(cell(row, "interface"));
  const networkInterface = host.interfaces.get(name) ?? {
    name,
    macAddress: "",
    mtu: "",
    flags: "",
  };
  networkInterface.linkState = text(cell(row, "link_state"), "");
  host.interfaces.set(name, networkInterface);
}

for (const row of rowsFor("V", "link_state")) {
  const host = ensureHost(cell(row, "host"), row);
  if (!host) {
    continue;
  }
  const name = text(cell(row, "interface"));
  const networkInterface = host.interfaces.get(name) ?? {
    name,
    macAddress: "",
    mtu: "",
    flags: "",
  };
  networkInterface.linkState = networkInterface.linkState ||
    text(cell(row, "link_state"), "");
  networkInterface.speedBPS = Math.max(
    number(networkInterface.speedBPS),
    number(row.__value)
  );
  host.interfaces.set(name, networkInterface);
}

function choosePrimaryAddress(addresses, zone) {
  return [...addresses].sort((left, right) => {
    if (zone === "mixed") {
      const leftExternal = left.zone === "external" ? 0 : 1;
      const rightExternal = right.zone === "external" ? 0 : 1;
      if (leftExternal !== rightExternal) {
        return leftExternal - rightExternal;
      }
    }
    const leftVirtual = isVirtualPlacementInterface(left.interface) ? 1 : 0;
    const rightVirtual = isVirtualPlacementInterface(right.interface) ? 1 : 0;
    if (leftVirtual !== rightVirtual) {
      return leftVirtual - rightVirtual;
    }
    const leftIPv6 = left.ip.includes(":") ? 1 : 0;
    const rightIPv6 = right.ip.includes(":") ? 1 : 0;
    return leftIPv6 - rightIPv6 || left.ip.localeCompare(right.ip);
  })[0];
}

for (const host of hostsByIdentity.values()) {
  const placementAddresses = host.addresses.filter((address) =>
    !isVirtualPlacementInterface(address.interface)
  );
  const classifiedAddresses = placementAddresses.length
    ? placementAddresses
    : host.addresses.filter((address) => address.zone === "internal");
  const primaryAddresses = classifiedAddresses.length
    ? classifiedAddresses
    : host.addresses;
  const zones = new Set(classifiedAddresses.map((address) => address.zone));
  host.companyPublic = classifiedAddresses.some((address) => address.companyPublic);
  host.hasExternalAddress = classifiedAddresses.some((address) => address.zone === "external");
  host.zone = zones.has("internal") && zones.has("external")
    ? "mixed"
    : zones.has("external") ? "external" : "internal";
  host.primaryAddress = choosePrimaryAddress(primaryAddresses, host.zone);
}

const nodesByID = new Map();
const subnetColorAssignments = new Map();

function subnetColorCandidate(subnet, attempt = 0) {
  const key = subnet || "private";
  const hue = 180 + (hashIndex(`${key}:h`, 31) + attempt * 7) % 31;
  const saturation = 64 + (hashIndex(`${key}:s`, 18) + attempt * 5) % 18;
  const lightness = 45 + (hashIndex(`${key}:l`, 12) + attempt) % 12;
  return `hsl(${hue}, ${saturation}%, ${lightness}%)`;
}

function subnetColor(subnet) {
  const key = subnet || "private";
  return subnetColorAssignments.get(key) ?? subnetColorCandidate(key);
}

function assignDistinctSubnetColors(subnets) {
  const used = new Set();
  for (const subnet of [...new Set(subnets)].sort()) {
    let attempt = 0;
    let color = subnetColorCandidate(subnet, attempt);
    while (used.has(color)) {
      attempt += 1;
      color = subnetColorCandidate(subnet, attempt);
    }
    subnetColorAssignments.set(subnet, color);
    used.add(color);
  }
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
      subnetInferred: Boolean(primary.subnetInferred),
      zone: host.zone,
      companyPublic: host.companyPublic,
      category: 4,
      symbolSize: 40,
      itemStyle: {
        color: subnetColor(primary.subnet),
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

function ensureEndpointNode(
  ip,
  hostname,
  zone,
  subnet,
  observer = "",
  isLocal = false,
  companyPublic = false,
  stableIdentity = ""
) {
  const observerHost = hostForReference(observer);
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

  let explicitHost = null;
  if (stableIdentity) {
    explicitHost = hostForReference(stableIdentity) ?? ensureHost(stableIdentity, {
      host_id: stableIdentity,
      host_name: hostname,
    });
    if (explicitHost && ip && !explicitHost.addresses.some((address) => address.ip === ip)) {
      const normalizedZone = normalizeZone(zone, ip);
      const reportedSubnet = text(subnet, normalizedZone === "internal" ? "private" : "");
      const normalizedSubnet = normalizedZone === "internal" && reportedSubnet === "private"
        ? fallbackPrivateSubnet(ip)
        : reportedSubnet;
      const address = {
        ip,
        cidr: ip,
        subnet: normalizedSubnet,
        subnetInferred: normalizedZone === "internal" && reportedSubnet === "private",
        zone: normalizedZone,
        interface: "observed",
        companyPublic,
      };
      explicitHost.addresses.push(address);
      explicitHost.primaryAddress = explicitHost.primaryAddress ?? address;
      explicitHost.zone = explicitHost.zone || normalizedZone;
      explicitHost.companyPublic = explicitHost.companyPublic || companyPublic;
      registerHostIP(ip, explicitHost);
    }
  }
  const knownHost = explicitHost ?? uniqueHostForIP(ip) ?? hostForReference(hostname);
  if (knownHost) {
    knownHost.companyPublic = knownHost.companyPublic || companyPublic;
    return ensureHostNode(knownHost);
  }
  const id = `ip:${ip}`;
  if (!nodesByID.has(id)) {
    const cleanHostname = endpointHostname(hostname, ip);
    const normalizedZone = normalizeZone(zone, ip);
    const reportedSubnet = text(subnet, normalizedZone === "internal" ? "private" : "");
    const normalizedSubnet = normalizedZone === "internal" && reportedSubnet === "private"
      ? fallbackPrivateSubnet(ip)
      : reportedSubnet;
    nodesByID.set(id, {
      id,
      name: cleanHostname || ip,
      displayName: cleanHostname || ip,
      hostname: cleanHostname,
      ip,
      subnet: normalizedSubnet,
      subnetInferred: normalizedZone === "internal" && reportedSubnet === "private",
      zone: normalizedZone,
      companyPublic,
      category: 4,
      symbolSize: 26,
      itemStyle: {
        color: subnetColor(normalizedSubnet),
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

for (const host of hostsByIdentity.values()) {
  if (host.addresses.length > 0) {
    ensureHostNode(host);
  }
}

const gatewaysBySubnet = new Map();
const routedGatewayCandidates = [];

function registerGatewaySubnet(gatewayNode, subnet, routeMetric = 0) {
  const normalizedSubnet = text(subnet, "");
  if (!normalizedSubnet || normalizedSubnet === "private" || normalizedSubnet === "0.0.0.0/0" || normalizedSubnet === "::/0") {
    return;
  }
  const candidates = gatewaysBySubnet.get(normalizedSubnet) ?? new Map();
  const existing = candidates.get(gatewayNode.id);
  if (!existing || routeMetric < existing.routeMetric) {
    candidates.set(gatewayNode.id, { node: gatewayNode, routeMetric });
  }
  gatewaysBySubnet.set(normalizedSubnet, candidates);
}

for (const row of rowsFor("M", "gateway_ip")) {
  const gatewayIP = text(cell(row, "gateway_ip"), "");
  if (!gatewayIP) {
    continue;
  }
  const gatewaySubnet = text(cell(row, "gateway_subnet"), "");
  const destinationSubnet = text(cell(row, "destination_subnet"), "");
  const routeMetric = number(cell(row, "route_metric"));
  const gatewayNode = ensureEndpointNode(
    gatewayIP,
    cell(row, "gateway_host"),
    cell(row, "gateway_zone"),
    gatewaySubnet
  );
  gatewayNode.isGateway = true;
  gatewayNode.gatewayRoutes = gatewayNode.gatewayRoutes ?? [];
  gatewayNode.gatewayRoutes.push({
    observer: text(cell(row, "observer")),
    interface: text(cell(row, "gateway_interface"), ""),
    destinationSubnet,
    routeMetric,
  });
  registerGatewaySubnet(gatewayNode, gatewaySubnet, routeMetric);
  registerGatewaySubnet(gatewayNode, destinationSubnet, routeMetric);
  if (destinationSubnet && destinationSubnet !== "0.0.0.0/0" && destinationSubnet !== "::/0") {
    routedGatewayCandidates.push({
      node: gatewayNode,
      destinationSubnet,
      routeMetric,
      prefixLength: Number(destinationSubnet.split("/")[1] ?? -1),
    });
  }
}

const flowLabelNames = [
  "observer", "observer_name", "source_id", "source_host", "source_ip", "source_company_public", "source_local", "source_zone", "source_subnet", "source_process",
  "target_id", "target_host", "target_ip", "target_company_public", "target_local", "target_zone", "target_subnet", "target_process", "protocol", "target_port",
  "gateway_host", "gateway_ip", "gateway_zone", "gateway_subnet", "gateway_interface",
];
const transmitByFlow = new Map();
for (const row of rowsFor("B", "source_ip")) {
  transmitByFlow.set(metricKey(row, flowLabelNames), number(row.__value));
}

function ensureFlowNodes(row) {
  const sourceIP = text(cell(row, "source_ip"), "");
  const targetIP = text(cell(row, "target_ip"), "");
  if (!sourceIP || !targetIP) {
    return null;
  }
  const observer = text(cell(row, "observer"));
  const sourceNode = ensureEndpointNode(
    sourceIP,
    cell(row, "source_host"),
    cell(row, "source_zone"),
    cell(row, "source_subnet"),
    observer,
    isTrue(cell(row, "source_local")),
    isTrue(cell(row, "source_company_public")),
    text(cell(row, "source_id"), "")
  );
  const targetNode = ensureEndpointNode(
    targetIP,
    cell(row, "target_host"),
    cell(row, "target_zone"),
    cell(row, "target_subnet"),
    observer,
    isTrue(cell(row, "target_local")),
    isTrue(cell(row, "target_company_public")),
    text(cell(row, "target_id"), "")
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
  if (gatewayNode) {
    gatewayNode.isGateway = true;
    registerGatewaySubnet(gatewayNode, cell(row, "gateway_subnet"));
    if (sourceNode.zone === "internal") {
      registerGatewaySubnet(gatewayNode, sourceNode.subnet);
    }
    if (targetNode.zone === "internal") {
      registerGatewaySubnet(gatewayNode, targetNode.subnet);
    }
  }
  return { observer, sourceNode, targetNode, gatewayNode };
}

function preferredGatewayForSubnet(subnet, observer = "") {
  const candidates = [...(gatewaysBySubnet.get(text(subnet, ""))?.values() ?? [])];
  candidates.sort((left, right) => {
    const leftObserved = left.node.gatewayRoutes?.some((route) => route.observer === observer) ? 0 : 1;
    const rightObserved = right.node.gatewayRoutes?.some((route) => route.observer === observer) ? 0 : 1;
    return leftObserved - rightObserved ||
      left.routeMetric - right.routeMetric ||
      left.node.id.localeCompare(right.node.id);
  });
  return candidates[0]?.node ?? null;
}

const flowRows = rowsFor("A", "source_ip");
for (const row of flowRows) {
  ensureFlowNodes(row);
}
const companyEgressNodes = [...nodesByID.values()]
  .filter((node) => node.companyPublic && !node.isGateway)
  .sort((left, right) => left.id.localeCompare(right.id));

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
  const {
    protocol, targetPort, sourceProcess, targetProcess, observer, active,
    transmitBPS, gatewayIP, gatewayInterface, egressPublicIP, routeOriginID,
    routeNodeIDs,
  } = flow;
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
      egressPublicIPs: new Set(),
      routeOrigins: new Set(),
      routePaths: new Map(),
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
  if (egressPublicIP) {
    detail.egressPublicIPs.add(egressPublicIP);
  }
  if (routeOriginID) {
    detail.routeOrigins.add(routeOriginID);
  }
  if (routeNodeIDs?.length > 1) {
    detail.routePaths.set(routeNodeIDs.join("\u001e"), [...routeNodeIDs]);
  }
}

for (const row of flowRows) {
  const endpoints = ensureFlowNodes(row);
  if (!endpoints) {
    continue;
  }
  const { observer, sourceNode, targetNode } = endpoints;
  let { gatewayNode } = endpoints;
  if (!gatewayNode) {
    if (sourceNode.zone === "internal" && targetNode.zone === "external") {
      gatewayNode = preferredGatewayForSubnet(sourceNode.subnet, observer);
    } else if (sourceNode.zone === "external" && targetNode.zone === "internal") {
      gatewayNode = preferredGatewayForSubnet(targetNode.subnet, observer);
    } else if (
      sourceNode.zone === "internal" &&
      targetNode.zone === "internal" &&
      sourceNode.subnet !== targetNode.subnet
    ) {
      gatewayNode = preferredGatewayForSubnet(targetNode.subnet, observer);
    }
  }
  const crossesUnmanagedExternalBoundary =
    (sourceNode.zone === "internal" && targetNode.zone === "external" && !targetNode.companyPublic) ||
    (sourceNode.zone === "external" && !sourceNode.companyPublic && targetNode.zone === "internal");
  const egressNode = crossesUnmanagedExternalBoundary && companyEgressNodes.length === 1
    ? companyEgressNodes[0]
    : null;
  const gatewayRoute = gatewayNode?.gatewayRoutes?.find((route) =>
    route.observer === observer && (route.destinationSubnet === "0.0.0.0/0" || route.destinationSubnet === "::/0")
  ) ?? gatewayNode?.gatewayRoutes?.find((route) => route.observer === observer);
  const flow = {
    protocol: text(cell(row, "protocol")).toLowerCase(),
    targetPort: text(cell(row, "target_port")),
    sourceProcess: text(cell(row, "source_process"), "unknown"),
    targetProcess: text(cell(row, "target_process"), "unknown"),
    observer,
    active: number(row.__value),
    transmitBPS: transmitByFlow.get(metricKey(row, flowLabelNames)) ?? 0,
    gatewayIP: gatewayNode?.ip ?? "",
    gatewayInterface: text(cell(row, "gateway_interface"), gatewayRoute?.interface ?? ""),
    egressPublicIP: egressNode?.ip ?? "",
    routeOriginID: sourceNode.id,
  };
  const chain = sourceNode.zone === "external" && targetNode.zone === "internal"
    ? [sourceNode, egressNode, gatewayNode, targetNode]
    : [sourceNode, gatewayNode, egressNode, targetNode];
  const uniqueChain = [];
  for (const node of chain) {
    if (node && !uniqueChain.some((candidate) => candidate.id === node.id)) {
      uniqueChain.push(node);
    }
  }
  flow.routeNodeIDs = uniqueChain.map((node) => node.id);
  if (uniqueChain.length > 1) {
    for (let index = 0; index < uniqueChain.length - 1; index += 1) {
      recordDirectionalFlow(uniqueChain[index], uniqueChain[index + 1], flow);
    }
  } else {
    recordDirectionalFlow(sourceNode, targetNode, flow);
  }
}

function directLineStyle(active, transmitBPS) {
  return {
    color: active > 0 ? "#4CAF50" : "#8A94A6",
    opacity: active > 0 ? 0.52 : 0.16,
    type: active > 0 ? "solid" : "dashed",
    width: EDGE_WIDTH,
  };
}

const links = [];
for (const direction of directionalFlows.values()) {
  const details = [...direction.details.values()].map((detail) => ({
    protocol: detail.protocol,
    targetPort: detail.targetPort,
    sourceProcesses: [...detail.sourceProcesses].sort(),
    targetProcesses: [...detail.targetProcesses].sort(),
    observers: [...detail.observers].sort(),
    gateways: [...detail.gateways].sort(),
    gatewayInterfaces: [...detail.gatewayInterfaces].sort(),
    egressPublicIPs: [...detail.egressPublicIPs].sort(),
    routeOrigins: [...detail.routeOrigins].sort(),
    routePaths: [...detail.routePaths.values()].sort((left, right) =>
      left.join("\u001e").localeCompare(right.join("\u001e"))
    ),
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
    routeOrigins: [...new Set(details.flatMap((detail) => detail.routeOrigins))].sort(),
    label: details.length === 1
      ? `${details[0].protocol}:${details[0].targetPort}`
      : `${details.length} flows`,
    lineStyle: directLineStyle(active, transmitBPS),
  });
}

const pathLabelNames = [
  "observer", "observer_name", "path_id", "source_id", "source_host", "source_ip", "source_zone", "source_subnet",
  "via_id", "via_host", "via_ingress_ip", "via_egress_ip", "via_zone", "via_subnet",
  "target_id", "target_host", "target_ip", "target_zone", "target_subnet", "process", "confidence",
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
    cell(row, "source_subnet"),
    "",
    false,
    false,
    text(cell(row, "source_id"), "")
  );
  const viaIngressIP = text(cell(row, "via_ingress_ip"), "");
  const viaEgressIP = text(cell(row, "via_egress_ip"), viaIngressIP);
  const viaNode = ensureEndpointNode(
    viaIngressIP || viaEgressIP,
    cell(row, "via_host"),
    cell(row, "via_zone"),
    cell(row, "via_subnet"),
    "",
    false,
    false,
    text(cell(row, "via_id"), "")
  );
  const targetNode = ensureEndpointNode(
    text(cell(row, "target_ip"), ""),
    cell(row, "target_host"),
    cell(row, "target_zone"),
    cell(row, "target_subnet"),
    "",
    false,
    false,
    text(cell(row, "target_id"), "")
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
      routeOrigins: [sourceNode.id],
      label: `path ${pathID.slice(0, 6)}`,
      lineStyle: {
        color: "#4C9AFF",
        opacity: path.active > 0 ? 0.58 : 0.24,
        type: "dotted",
        width: EDGE_WIDTH,
      },
    });
  }
}

const nodes = [...nodesByID.values()].sort((left, right) => left.id.localeCompare(right.id));

for (const node of nodes) {
  if (node.isGateway || node.zone !== "internal" || !node.subnetInferred) {
    continue;
  }
  const routedMatch = routedGatewayCandidates
    .filter((candidate) => ipv4CIDRContains(candidate.destinationSubnet, node.ip))
    .sort((left, right) =>
      right.prefixLength - left.prefixLength ||
      left.routeMetric - right.routeMetric ||
      left.node.id.localeCompare(right.node.id)
    )[0];
  if (routedMatch) {
    node.subnet = routedMatch.destinationSubnet;
    node.subnetInferred = false;
  }
}

assignDistinctSubnetColors(
  nodes
    .filter((node) => !node.isGateway && node.zone === "internal")
    .map((node) => node.subnet || "private")
);

for (const node of nodes) {
  if (node.isGateway) {
    node.role = "gateway";
    node.category = 3;
    node.symbol = "diamond";
    node.symbolSize = Math.max(36, node.symbolSize);
    node.itemStyle.color = NODE_COLORS.gateway;
  } else if (node.companyPublic) {
    node.role = "company-external";
    node.category = 2;
    node.itemStyle.color = NODE_COLORS.companyExternal;
  } else if (node.zone === "external" || node.zone === "mixed") {
    node.role = node.host ? "external-agent" : "unmanaged-external";
    node.category = node.host ? 1 : 0;
    node.itemStyle.color = node.host ? NODE_COLORS.externalAgent : NODE_COLORS.unmanagedExternal;
  } else {
    node.role = "behind-gateway";
    node.category = 4;
    node.itemStyle.color = subnetColor(node.subnet);
  }
}

for (const node of nodes) {
  if (node.role !== "behind-gateway") {
    continue;
  }
  const candidates = [...(gatewaysBySubnet.get(node.subnet)?.values() ?? [])]
    .filter((candidate) => candidate.node.id !== node.id)
    .sort((left, right) =>
      left.routeMetric - right.routeMetric || left.node.id.localeCompare(right.node.id)
    );
  if (candidates.length > 0) {
    node.parentGateway = candidates[0].node.id;
  }
}

for (const node of nodes) {
  if (!node.parentGateway) {
    continue;
  }
  links.push({
    id: `topology:${node.parentGateway}:${node.id}`,
    kind: "topology",
    source: node.parentGateway,
    target: node.id,
    subnet: node.subnet,
    active: 0,
    transmitBPS: 0,
    label: node.subnet,
    symbol: ["none", "none"],
    lineStyle: {
      color: subnetColor(node.subnet),
      opacity: 0.24,
      type: "dashed",
      width: EDGE_WIDTH,
    },
  });
}

if (companyEgressNodes.length === 1) {
  const publicEgress = companyEgressNodes[0];
  for (const gateway of nodes.filter((node) => node.isGateway)) {
    if (gateway.id === publicEgress.id) {
      continue;
    }
    links.push({
      id: `topology:egress:${gateway.id}:${publicEgress.id}`,
      kind: "topology",
      topologyRole: "public-egress",
      source: gateway.id,
      target: publicEgress.id,
      subnet: publicEgress.ip,
      active: 0,
      transmitBPS: 0,
      label: "public egress",
      symbol: ["none", "none"],
      lineStyle: {
        color: NODE_COLORS.companyExternal,
        opacity: 0.3,
        type: "dashed",
        width: EDGE_WIDTH,
      },
    });
  }
}

const directedLinks = new Map();
for (const link of links) {
  const key = `${link.source}\u001f${link.target}`;
  const group = directedLinks.get(key) ?? [];
  group.push(link);
  directedLinks.set(key, group);
}
for (const group of directedLinks.values()) {
  const kindOrder = { direct: 0, inferred: 1, topology: 2 };
  group.sort((left, right) =>
    (kindOrder[left.kind] ?? 9) - (kindOrder[right.kind] ?? 9) ||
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

function applyNodeLabel(node) {
  node.label = {
    ...(node.label ?? {}),
    show: Boolean(node.host || node.zone !== "external" || node.companyPublic),
    position: "bottom",
  };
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

function positionExternalGrid(items) {
  const sorted = [...items].sort((left, right) => left.id.localeCompare(right.id));
  if (!sorted.length) {
    return;
  }
  const availableWidth = Math.max(900, Math.min(1500, chartWidth * 1.25));
  const columns = Math.min(24, Math.max(1, Math.ceil(Math.sqrt(sorted.length * 4))));
  const rows = Math.ceil(sorted.length / columns);
  const spacingX = columns < 2 ? 0 : Math.min(72, availableWidth / (columns - 1));
  const spacingY = rows < 2 ? 0 : Math.min(54, 280 / (rows - 1));
  const symbolSize = Math.max(
    8,
    Math.min(18, spacingX || 18, (spacingY || 26) * 0.7)
  );
  sorted.forEach((node, index) => {
    const row = Math.floor(index / columns);
    const column = index % columns;
    const itemsInRow = Math.min(columns, sorted.length - row * columns);
    node.x = (column - (itemsInRow - 1) / 2) * spacingX;
    node.y = -620 + (row - (rows - 1) / 2) * spacingY;
    node.symbolSize = symbolSize;
    applyNodeLabel(node);
  });
}

const unmanagedExternalNodes = nodes.filter((node) => node.role === "unmanaged-external");
const externalAgentNodes = nodes.filter((node) => node.role === "external-agent");
const companyPublicNodes = nodes.filter((node) => node.role === "company-external");
const gatewayNodes = nodes.filter((node) => node.role === "gateway");
const internalNodes = nodes.filter((node) => node.role === "behind-gateway");

for (const node of nodes) {
  node.tier = node.role;
}

positionExternalGrid(unmanagedExternalNodes);
positionRow(externalAgentNodes, -310, 210);
positionRow(companyPublicNodes, 0, 210);

const internalGroups = new Map();
for (const node of internalNodes) {
  const subnet = node.subnet || "private";
  const group = internalGroups.get(subnet) ?? [];
  group.push(node);
  internalGroups.set(subnet, group);
  node.subnetGroup = subnet;
  node.tier = node.parentGateway ? "gateway-subnet" : "local-subnet";
}

const GATEWAY_LEVEL_Y = 300;
const LOCAL_SUBNET_LEVEL_Y = 720;
const LOCAL_MEMBER_COLUMN_SPACING = 110;
const LOCAL_MEMBER_ROW_SPACING = 100;
const LOCAL_SUBNET_HORIZONTAL_GAP = 70;
const LOCAL_GATEWAY_TREE_GAP = 160;
const LOCAL_GATEWAY_TREE_MIN_WIDTH = 220;

const subnetLayouts = [...internalGroups.entries()]
  .sort(([left], [right]) => compareSubnetNames(left, right))
  .map(([subnet, members]) => {
    members.sort((left, right) => left.id.localeCompare(right.id));
    const parentGateway = members
      .map((member) => member.parentGateway)
      .filter(Boolean)
      .sort()[0] ?? "";
    const columns = Math.min(
      4,
      Math.max(1, Math.ceil(Math.sqrt(members.length * 1.5)))
    );
    return {
      subnet,
      members,
      parentGateway,
      columns,
      width: Math.max(
        150,
        (columns - 1) * LOCAL_MEMBER_COLUMN_SPACING + 90
      ),
    };
  });

const gatewayIDs = new Set(gatewayNodes.map((gateway) => gateway.id));
const sortedGateways = [...gatewayNodes].sort((left, right) => {
  const leftIP = ipv4Number(left.ip);
  const rightIP = ipv4Number(right.ip);
  if (leftIP !== null && rightIP !== null && leftIP !== rightIP) {
    return leftIP - rightIP;
  }
  return left.id.localeCompare(right.id);
});
const gatewayTrees = sortedGateways.map((gateway) => {
  const subnets = subnetLayouts.filter((layout) => layout.parentGateway === gateway.id);
  const childrenWidth = subnets.reduce((sum, layout) => sum + layout.width, 0) +
    Math.max(0, subnets.length - 1) * LOCAL_SUBNET_HORIZONTAL_GAP;
  return {
    gateway,
    subnets,
    width: Math.max(LOCAL_GATEWAY_TREE_MIN_WIDTH, childrenWidth),
  };
});
for (const subnet of subnetLayouts.filter((layout) =>
  !layout.parentGateway || !gatewayIDs.has(layout.parentGateway)
)) {
  gatewayTrees.push({
    gateway: null,
    subnets: [subnet],
    width: Math.max(LOCAL_GATEWAY_TREE_MIN_WIDTH, subnet.width),
  });
}

const gatewayForestWidth = gatewayTrees.reduce((sum, tree) => sum + tree.width, 0) +
  Math.max(0, gatewayTrees.length - 1) * LOCAL_GATEWAY_TREE_GAP;
let gatewayTreeLeft = -gatewayForestWidth / 2;

gatewayTrees.forEach((tree, treeIndex) => {
  const treeCenterX = gatewayTreeLeft + tree.width / 2;
  if (tree.gateway) {
    const gateway = tree.gateway;
    gateway.x = treeCenterX;
    gateway.y = GATEWAY_LEVEL_Y;
    gateway.subnetGroup = gateway.subnet || `gateway:${gateway.id}`;
    gateway.gatewayTree = treeIndex;
    gateway.tier = "gateway";
    applyNodeLabel(gateway);
    gateway.label = {
      ...(gateway.label ?? {}),
      show: true,
      formatter: `${gateway.displayName}\n${gateway.subnetGroup}`,
    };
  }

  const childrenWidth = tree.subnets.reduce((sum, subnet) => sum + subnet.width, 0) +
    Math.max(0, tree.subnets.length - 1) * LOCAL_SUBNET_HORIZONTAL_GAP;
  let subnetLeft = treeCenterX - childrenWidth / 2;
  tree.subnets.forEach((subnetLayout, subnetIndex) => {
    const {
      subnet, members, columns, width,
    } = subnetLayout;
    const subnetCenterX = subnetLeft + width / 2;
    members.forEach((member, memberIndex) => {
      const row = Math.floor(memberIndex / columns);
      const column = memberIndex % columns;
      const membersInRow = Math.min(
        columns,
        members.length - row * columns
      );
      member.x = subnetCenterX +
        (column - (membersInRow - 1) / 2) * LOCAL_MEMBER_COLUMN_SPACING;
      member.y = LOCAL_SUBNET_LEVEL_Y + row * LOCAL_MEMBER_ROW_SPACING;
      member.gatewayTree = treeIndex;
      member.subnetCluster = subnetIndex;
      applyNodeLabel(member);
    });

    const subnetHeader = members[0];
    if (subnetHeader) {
      subnetHeader.subnetHeader = true;
      subnetHeader.label = {
        ...(subnetHeader.label ?? {}),
        show: true,
        formatter: `${subnetHeader.displayName}\n${subnet}`,
      };
    }
    subnetLeft += width + LOCAL_SUBNET_HORIZONTAL_GAP;
  });

  gatewayTreeLeft += tree.width + LOCAL_GATEWAY_TREE_GAP;
});

function normalizeNodeCoordinateAspect(items) {
  if (items.length < 2) {
    return;
  }
  const xs = items.map((node) => node.x);
  const ys = items.map((node) => node.y);
  const minX = Math.min(...xs);
  const maxX = Math.max(...xs);
  const minY = Math.min(...ys);
  const maxY = Math.max(...ys);
  const width = maxX - minX;
  const height = maxY - minY;
  if (width <= 0 || height <= 0) {
    return;
  }
  const viewWidth = Math.max(1, chartWidth - 120);
  const viewHeight = Math.max(1, chartHeight - 140);
  const viewAspect = viewWidth / viewHeight;
  const coordinateAspect = width / height;
  if (coordinateAspect < viewAspect) {
    const centerX = (minX + maxX) / 2;
    const scaleX = Math.min(4, viewAspect / coordinateAspect);
    for (const node of items) {
      node.x = centerX + (node.x - centerX) * scaleX;
    }
  } else if (coordinateAspect > viewAspect) {
    const centerY = (minY + maxY) / 2;
    const scaleY = Math.min(4, coordinateAspect / viewAspect);
    for (const node of items) {
      node.y = centerY + (node.y - centerY) * scaleY;
    }
  }
}

normalizeNodeCoordinateAspect(nodes);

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
  node = nodesByID.get(node?.id) ?? node;
  const host = node.host;
  const gatewayRoutes = (node.gatewayRoutes ?? [])
    .sort((left, right) =>
      left.routeMetric - right.routeMetric ||
      left.destinationSubnet.localeCompare(right.destinationSubnet)
    )
    .slice(0, 12)
    .map((route) =>
      `${escapeHtml(route.destinationSubnet)} via ${escapeHtml(route.interface || "unknown interface")} (metric ${escapeHtml(route.routeMetric)})`
    );
  if (!host) {
    return [
      `<strong>${escapeHtml(node.displayName)}</strong>`,
      `IP: ${escapeHtml(node.ip)}`,
      `Type: ${escapeHtml(node.role)}`,
      `Zone: ${escapeHtml(node.zone)}`,
      node.subnet ? `Subnet: ${escapeHtml(node.subnet)}` : "",
      node.parentGateway
        ? `Gateway: ${escapeHtml(nodesByID.get(node.parentGateway)?.displayName ?? node.parentGateway)}`
        : "",
      gatewayRoutes.length ? `<br/><strong>Routes</strong><br/>${gatewayRoutes.join("<br/>")}` : "",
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
      networkInterface.linkState ? `link ${networkInterface.linkState}` : "",
      networkInterface.speedBPS ? formatBitRate(networkInterface.speedBPS) : "",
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
    `Host ID: ${escapeHtml(host.hostID)}`,
    host.hostname !== host.hostID ? `DNS name: ${escapeHtml(host.hostname)}` : "",
    `Type: ${escapeHtml(node.role)}`,
    `Zone: ${escapeHtml(host.zone)}`,
    node.parentGateway
      ? `Gateway: ${escapeHtml(nodesByID.get(node.parentGateway)?.displayName ?? node.parentGateway)}`
      : "",
    host.system.osName
      ? `OS: ${escapeHtml(host.system.osName)} ${escapeHtml(host.system.osVersion)} (${escapeHtml(host.system.architecture)})`
      : "",
    host.system.kernel ? `Kernel: ${escapeHtml(host.system.kernel)}` : "",
    host.hardware.cpuModel
      ? `CPU: ${escapeHtml(host.hardware.cpuModel)}${host.logicalCPUs ? ` (${escapeHtml(host.logicalCPUs)} logical)` : ""}`
      : host.logicalCPUs ? `Logical CPUs: ${escapeHtml(host.logicalCPUs)}` : "",
    host.hardware.virtualization || host.hardware.container
      ? `Placement: ${escapeHtml([
        host.hardware.virtualization,
        host.hardware.container,
      ].filter(Boolean).join(" / "))}`
      : "",
    host.uptimeSeconds ? `Uptime: ${escapeHtml(formatDuration(host.uptimeSeconds))}` : "",
    host.load.one !== null || host.load.five !== null || host.load.fifteen !== null
      ? `Load 1/5/15: ${escapeHtml([
        host.load.one,
        host.load.five,
        host.load.fifteen,
      ].map((value) => value === null ? "n/a" : Number(value).toFixed(2)).join(" / "))}`
      : "",
    host.memoryTotal
      ? `Memory: ${escapeHtml(formatBytes(memoryUsed))} / ${escapeHtml(formatBytes(host.memoryTotal))} (${escapeHtml(formatBytes(host.memoryAvailable))} available)`
      : "",
    disks.length ? `<br/><strong>Disks</strong><br/>${disks.join("<br/>")}` : "",
    interfaces.length ? `<br/><strong>Interfaces</strong><br/>${interfaces.join("<br/>")}` : "",
    listeners.length ? `<br/><strong>Open ports</strong><br/>${listeners.join("<br/>")}` : "",
    host.listeners.length > listeners.length ? `<br/>+${host.listeners.length - listeners.length} more` : "",
    gatewayRoutes.length ? `<br/><strong>Routes</strong><br/>${gatewayRoutes.join("<br/>")}` : "",
  ].filter(Boolean).join("<br/>");
}

function directLinkTooltip(item) {
  const source = nodesByID.get(item.source);
  const target = nodesByID.get(item.target);
  const routePaths = new Map();
  for (const detail of item.details) {
    for (const path of detail.routePaths ?? []) {
      routePaths.set(path.join("\u001e"), path);
    }
  }
  const routeRows = [...routePaths.values()].slice(0, 8).map((path) =>
    path.map((nodeID) => {
      const node = nodesByID.get(nodeID);
      if (!node) {
        return escapeHtml(nodeID);
      }
      const name = node.displayName || node.ip || nodeID;
      return node.ip && node.ip !== name
        ? `${escapeHtml(name)} (${escapeHtml(node.ip)})`
        : escapeHtml(name);
    }).join(" &rarr; ")
  );
  const rows = item.details.slice(0, 20).map((detail) => {
    const sourceProcess = detail.sourceProcesses.join(", ");
    const targetProcess = detail.targetProcesses.join(", ");
    const processes = sourceProcess || targetProcess
      ? ` | ${escapeHtml(sourceProcess || "unknown")} -> ${escapeHtml(targetProcess || "unknown")}`
      : "";
    const gateways = detail.gateways.length
      ? ` | via ${escapeHtml(detail.gateways.join(", "))}${detail.gatewayInterfaces.length ? ` (${escapeHtml(detail.gatewayInterfaces.join(", "))})` : ""}`
      : "";
    const publicEgress = detail.egressPublicIPs.length
      ? ` | public egress ${escapeHtml(detail.egressPublicIPs.join(", "))}`
      : "";
    return `${escapeHtml(detail.protocol)}:${escapeHtml(detail.targetPort)} | active ${escapeHtml(detail.active)} | ${escapeHtml(formatBitRate(detail.transmitBPS))}${processes}${gateways}${publicEgress}`;
  });
  return [
    `<strong>${escapeHtml(source?.displayName ?? item.source)} &rarr; ${escapeHtml(target?.displayName ?? item.target)}</strong>`,
    `Active: ${escapeHtml(item.active)} | Traffic: ${escapeHtml(formatBitRate(item.transmitBPS))}`,
    routeRows.length ? `<br/><strong>Full route to final address</strong><br/>${routeRows.join("<br/>")}` : "",
    routePaths.size > routeRows.length ? `+${routePaths.size - routeRows.length} more routes` : "",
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

function topologyLinkTooltip(item) {
  const source = nodesByID.get(item.source);
  const target = nodesByID.get(item.target);
  if (item.topologyRole === "public-egress") {
    return [
      "<strong>Gateway public egress</strong>",
      `${escapeHtml(source?.displayName ?? item.source)} &rarr; ${escapeHtml(target?.displayName ?? item.target)}`,
      `Public IP: ${escapeHtml(target?.ip ?? item.subnet)}`,
      "Evidence: the only company external address in the selected data",
    ].join("<br/>");
  }
  return [
    "<strong>Gateway subnet placement</strong>",
    `${escapeHtml(source?.displayName ?? item.source)} &rarr; ${escapeHtml(target?.displayName ?? item.target)}`,
    `Subnet: ${escapeHtml(item.subnet)}`,
    "Source: route tables reported by Atlas agents",
  ].join("<br/>");
}

function installRouteHoverHighlight(chart) {
  if (!chart?.on || !chart?.off) {
    return;
  }
  const handlerKey = "__dnsNetScapeAtlasRouteHover";
  const previous = chart[handlerKey];
  if (previous) {
    chart.off("mouseover", previous.mouseover);
    previous.zr?.off?.("globalout", previous.globalout);
  }

  let highlightedEdges = [];
  let highlightedNodes = [];
  let activeOriginID = "";
  const nodeIndexByID = new Map(nodes.map((node, index) => [node.id, index]));
  const linkIndexByID = new Map(links.map((link, index) => [link.id, index]));
  const routeEdgeIndexesByOrigin = new Map();
  const routeOriginsByNode = new Map();
  const adjacentEdgeIndexesByNode = new Map();
  links.forEach((link, index) => {
    for (const origin of link.routeOrigins ?? []) {
      const indexes = routeEdgeIndexesByOrigin.get(origin) ?? [];
      indexes.push(index);
      routeEdgeIndexesByOrigin.set(origin, indexes);
    }
    for (const nodeID of [link.source, link.target]) {
      const indexes = adjacentEdgeIndexesByNode.get(nodeID) ?? [];
      indexes.push(index);
      adjacentEdgeIndexesByNode.set(nodeID, indexes);
      if (link.kind !== "topology") {
        const origins = routeOriginsByNode.get(nodeID) ?? new Set();
        for (const origin of link.routeOrigins ?? []) {
          origins.add(origin);
        }
        routeOriginsByNode.set(nodeID, origins);
      }
    }
  });

  const completeRouteEdgeIndexesForNode = (nodeID) => {
    const routeOrigins = routeOriginsByNode.get(nodeID) ?? new Set();
    if (routeOrigins.size > 0) {
      return [...new Set(
        [...routeOrigins].flatMap((origin) =>
          routeEdgeIndexesByOrigin.get(origin) ?? []
        )
      )];
    }
    return adjacentEdgeIndexesByNode.get(nodeID) ?? [];
  };

  const focusForEdgeIndexes = (edgeIndexes, extraNodeIDs = []) => {
    const focusedNodeIDs = new Set(extraNodeIDs);
    for (const edgeIndex of edgeIndexes) {
      focusedNodeIDs.add(links[edgeIndex].source);
      focusedNodeIDs.add(links[edgeIndex].target);
    }
    return {
      edge: [...new Set(edgeIndexes)],
      node: [...focusedNodeIDs]
        .map((nodeID) => nodeIndexByID.get(nodeID))
        .filter((index) => index !== undefined),
    };
  };

  nodes.forEach((node) => {
    const edgeIndexes = completeRouteEdgeIndexesForNode(node.id);
    node.emphasis = {
      focus: focusForEdgeIndexes(edgeIndexes, [node.id]),
      blurScope: "series",
      scale: false,
      itemStyle: {
        opacity: 1,
        borderWidth: Math.max(3, number(node.itemStyle?.borderWidth)),
        shadowBlur: 14,
        shadowColor: node.itemStyle?.color ?? "#FFFFFF",
      },
      label: { show: true },
    };
  });

  links.forEach((link, index) => {
    const origins = new Set(link.routeOrigins ?? []);
    const routeIndexes = origins.size > 0
      ? [...new Set(
        [...origins].flatMap((origin) => routeEdgeIndexesByOrigin.get(origin) ?? [])
      )]
      : [index];
    link.emphasis = {
      focus: focusForEdgeIndexes(routeIndexes, [...origins]),
      blurScope: "series",
      lineStyle: {
        ...(link.lineStyle ?? {}),
        opacity: 1,
        width: EDGE_WIDTH,
      },
      label: { show: true },
    };
  });

  const clearHighlight = () => {
    if (highlightedEdges.length > 0 && chart.dispatchAction) {
      chart.dispatchAction({
        type: "downplay",
        batch: highlightedEdges.map((dataIndex) => ({
          seriesId: GRAPH_SERIES_ID,
          dataType: "edge",
          dataIndex,
        })),
      });
    }
    if (highlightedNodes.length > 0 && chart.dispatchAction) {
      chart.dispatchAction({
        type: "downplay",
        batch: highlightedNodes.map((dataIndex) => ({
          seriesId: GRAPH_SERIES_ID,
          dataType: "node",
          dataIndex,
        })),
      });
    }
    highlightedEdges = [];
    highlightedNodes = [];
    activeOriginID = "";
  };

  const highlightEdges = (edgeIndexes, focusKey, extraNodeIDs = []) => {
    if (!edgeIndexes.length) {
      clearHighlight();
      return;
    }
    if (activeOriginID === focusKey) {
      return;
    }
    clearHighlight();
    highlightedEdges = edgeIndexes;
    const routeNodeIDs = new Set(extraNodeIDs);
    for (const edgeIndex of highlightedEdges) {
      routeNodeIDs.add(links[edgeIndex].source);
      routeNodeIDs.add(links[edgeIndex].target);
    }
    highlightedNodes = [...routeNodeIDs]
      .map((nodeID) => nodeIndexByID.get(nodeID))
      .filter((index) => index !== undefined);
    if (highlightedEdges.length === 0) {
      return;
    }
    activeOriginID = focusKey;
    if (chart.dispatchAction) {
      chart.dispatchAction({
        type: "highlight",
        batch: highlightedEdges.map((dataIndex) => ({
          seriesId: GRAPH_SERIES_ID,
          dataType: "edge",
          dataIndex,
        })),
      });
      chart.dispatchAction({
        type: "highlight",
        batch: highlightedNodes.map((dataIndex) => ({
          seriesId: GRAPH_SERIES_ID,
          dataType: "node",
          dataIndex,
        })),
      });
    }
  };

  const highlightNode = (hoveredNode) => {
    const nodeID = hoveredNode.id;
    const edgeIndexes = completeRouteEdgeIndexesForNode(nodeID);
    highlightEdges(edgeIndexes, `node:${nodeID}`, [nodeID]);
  };

  const nodeUnderPointer = (params) => {
    const pointerEvent = params.event?.event ?? params.event;
    const pointerX = Number(
      params.event?.offsetX ??
      pointerEvent?.offsetX ??
      pointerEvent?.zrX
    );
    const pointerY = Number(
      params.event?.offsetY ??
      pointerEvent?.offsetY ??
      pointerEvent?.zrY
    );
    if (
      !Number.isFinite(pointerX) ||
      !Number.isFinite(pointerY) ||
      typeof chart.convertToPixel !== "function"
    ) {
      return null;
    }

    let nearest = null;
    let nearestDistance = Infinity;
    for (const node of nodes) {
      const pixel = chart.convertToPixel(
        { seriesId: GRAPH_SERIES_ID },
        [node.x, node.y]
      );
      if (!Array.isArray(pixel) || !Number.isFinite(pixel[0]) || !Number.isFinite(pixel[1])) {
        continue;
      }
      const size = Array.isArray(node.symbolSize)
        ? node.symbolSize
        : [node.symbolSize, node.symbolSize];
      const radiusX = Math.max(12, number(size[0]) / 2 + 8);
      const radiusY = Math.max(12, number(size[1]) / 2 + 8);
      const dx = (pointerX - pixel[0]) / radiusX;
      const dy = (pointerY - pixel[1]) / radiusY;
      const distance = dx * dx + dy * dy;
      if (distance <= 1 && distance < nearestDistance) {
        nearest = node;
        nearestDistance = distance;
      }
    }
    return nearest;
  };

  const mouseover = (params) => {
    const isEdgeEvent = params.dataType === "edge" || (
      params.data &&
      params.data.source !== undefined &&
      params.data.target !== undefined
    );
    if (isEdgeEvent) {
      const coveringNode = nodeUnderPointer(params);
      if (coveringNode) {
        const dataIndex = nodeIndexByID.get(coveringNode.id);
        chart.dispatchAction?.({ type: "hideTip" });
        chart.dispatchAction?.({
          type: "showTip",
          seriesId: GRAPH_SERIES_ID,
          dataType: "node",
          dataIndex,
        });
        highlightNode(coveringNode);
        return;
      }
      const indexedLink = Number.isInteger(params.dataIndex)
        ? links[params.dataIndex]
        : null;
      const linkIndex = linkIndexByID.get(params.data?.id);
      const hoveredLink = linkIndex !== undefined
        ? links[linkIndex]
        : indexedLink ?? links.find((link) =>
          link.source === params.data?.source &&
          link.target === params.data?.target &&
          link.kind === params.data?.kind
        );
      if (!hoveredLink) {
        clearHighlight();
        return;
      }
      const origins = new Set(hoveredLink.routeOrigins ?? []);
      const routeEdgeIndexes = origins.size > 0
        ? [...new Set(
          [...origins].flatMap((origin) => routeEdgeIndexesByOrigin.get(origin) ?? [])
        )]
        : [links.indexOf(hoveredLink)];
      highlightEdges(
        routeEdgeIndexes,
        `edge:${hoveredLink.id}`,
        [...origins]
      );
      return;
    }

    const indexedNode = Number.isInteger(params.dataIndex)
      ? nodes[params.dataIndex]
      : null;
    const hoveredNode = nodesByID.get(params.data?.id) ??
      indexedNode ??
      nodes.find((node) =>
        node.name === params.name ||
        node.displayName === params.name
      );
    if (!hoveredNode) {
      clearHighlight();
      return;
    }
    highlightNode(hoveredNode);
  };
  const zr = chart.getZr?.();
  const globalout = () => clearHighlight();

  chart.on("mouseover", mouseover);
  zr?.on?.("globalout", globalout);
  chart[handlerKey] = { mouseover, globalout, zr };
}

function installNodeLayering(chart) {
  if (!chart?.on || !chart?.off) {
    return;
  }
  const handlerKey = "__dnsNetScapeAtlasNodeLayering";
  const previous = chart[handlerKey];
  if (previous) {
    chart.off("finished", previous);
  }

  const raiseNodes = () => {
    const chartModel = chart.getModel?.();
    const models = chartModel?.getSeriesById?.(GRAPH_SERIES_ID) ?? [];
    const seriesModel = Array.isArray(models) ? models[0] : models;
    const data = seriesModel?.getData?.();
    const edgeData = seriesModel?.getEdgeData?.();
    let changed = false;
    data?.eachItemGraphicEl?.((symbolElement) => {
      const symbolPath = symbolElement?.getSymbolPath?.() ??
        symbolElement?.childAt?.(0);
      if (
        symbolPath && (
          number(symbolPath.zlevel) !== NODE_ZLEVEL ||
          number(symbolPath.z) !== NODE_Z ||
          number(symbolPath.z2) !== NODE_Z2
        )
      ) {
        symbolPath.zlevel = NODE_ZLEVEL;
        symbolPath.z = NODE_Z;
        symbolPath.z2 = NODE_Z2;
        symbolPath.markRedraw?.();
        changed = true;
      }
    });
    edgeData?.eachItemGraphicEl?.((edgeElement) => {
      const lowerEdgeElement = (element) => {
        if (!element) {
          return;
        }
        if (
          number(element.zlevel) !== 0 ||
          number(element.z) !== 0 ||
          number(element.z2) !== 0
        ) {
          element.zlevel = 0;
          element.z = 0;
          element.z2 = 0;
          element.markRedraw?.();
          changed = true;
        }
      };
      lowerEdgeElement(edgeElement);
      edgeElement?.traverse?.(lowerEdgeElement);
    });
    if (changed) {
      chart.getZr?.().refresh?.();
    }
  };

  chart.on("finished", raiseNodes);
  chart[handlerKey] = raiseNodes;
}

installRouteHoverHighlight(context.panel.chart);
installNodeLayering(context.panel.chart);

return {
  animation: false,
  legend: {
    top: 4,
    left: 8,
    textStyle: { color: textColor },
    data: ["Unknown external", "External agent", "Company external", "Gateway", "Behind gateway"],
  },
  graphic: [
    {
      type: "text",
      right: 16,
      top: 8,
      silent: true,
      style: {
        text: "solid: active   faint dashed: subnet placement   blue dotted: inferred path",
        fill: mutedColor,
        fontSize: 11,
      },
    },
  ],
  tooltip: {
    trigger: "item",
    confine: true,
    renderMode: "html",
    enterable: true,
    alwaysShowContent: false,
    hideDelay: 1000,
    transitionDuration: 0,
    extraCssText: "max-width:min(520px,45vw);max-height:45vh;overflow:hidden auto;white-space:normal;line-height:1.35;",
    position: (point, params, dom, rect, size) => {
      const gap = 16;
      const margin = 8;
      const contentWidth = Math.min(size.contentSize[0], 520);
      const contentHeight = Math.min(size.contentSize[1], size.viewSize[1] * 0.45);
      let left = point[0] + gap;
      let top = point[1] + gap;
      if (left + contentWidth + margin > size.viewSize[0]) {
        left = point[0] - contentWidth - gap;
      }
      if (top + contentHeight + margin > size.viewSize[1]) {
        top = point[1] - contentHeight - gap;
      }
      return [
        Math.max(margin, left),
        Math.max(margin, top),
      ];
    },
    backgroundColor: panelColor,
    borderColor: isDark ? "#48515B" : "#D0D7DE",
    textStyle: { color: textColor, fontSize: 12 },
    formatter: (params) => {
      if (params.dataType === "edge") {
        if (params.data.kind === "inferred") {
          return inferredLinkTooltip(params.data);
        }
        if (params.data.kind === "topology") {
          return topologyLinkTooltip(params.data);
        }
        return directLinkTooltip(params.data);
      }
      return hostTooltip(params.data);
    },
  },
  series: [
    {
      id: GRAPH_SERIES_ID,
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
        { name: "Unknown external", itemStyle: { color: NODE_COLORS.unmanagedExternal } },
        { name: "External agent", itemStyle: { color: NODE_COLORS.externalAgent } },
        { name: "Company external", itemStyle: { color: NODE_COLORS.companyExternal } },
        { name: "Gateway", itemStyle: { color: NODE_COLORS.gateway } },
        { name: "Behind gateway", itemStyle: { color: NODE_COLORS.behindGateway } },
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
        focus: "none",
        lineStyle: { opacity: 1, width: EDGE_WIDTH },
        label: { show: true },
        edgeLabel: { show: true },
      },
      blur: {
        itemStyle: { opacity: 0.12 },
        lineStyle: { opacity: 0.025, width: EDGE_WIDTH },
        label: { opacity: 0.12 },
        edgeLabel: { show: false },
      },
    },
  ],
};
