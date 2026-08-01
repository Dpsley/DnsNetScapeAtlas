const NODE_COLORS = {
  unmanagedExternal: "#D95F59",
  externalAgent: "#E0A72E",
  companyExternal: "#3BA272",
  gateway: "#2979FF",
  behindGateway: "#26C6DA",
  workstation: "#0891B2",
  networkZone: "#64748B",
};
const STATUS_COLORS = {
  fresh: "#22C55E",
  aging: "#F59E0B",
  stale: "#EF4444",
  unknown: "#94A3B8",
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
const sectionBorderColor = isDark ? "rgba(148,163,184,.38)" : "rgba(71,85,105,.34)";
const sectionFill = isDark ? "rgba(15,23,42,.22)" : "rgba(248,250,252,.62)";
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

// Workstations are selected by an explicit discovery vantage (for example
// `corp-pc`), never by the machine name or by the workstation hosts file.
for (const row of rowsFor("W", "vantage")) {
  const host = ensureHost(cell(row, "host") || cell(row, "observer"), row);
  if (!host) {
    continue;
  }
  host.workstationVantages = host.workstationVantages ?? new Set();
  host.workstationVantages.add(text(cell(row, "vantage"), "workstation"));
  host.isWorkstation = true;
}

for (const row of rowsFor("AA", "vantage")) {
  const host = ensureHost(cell(row, "host") || cell(row, "observer"), row);
  if (!host) {
    continue;
  }
  host.discoveryTimestamps = host.discoveryTimestamps ?? new Map();
  host.discoveryTimestamps.set(
    text(cell(row, "vantage"), "workstation"),
    number(row.__value)
  );
}

for (const row of rowsFor("X", "host")) {
  const host = ensureHost(cell(row, "host"), row);
  if (host) {
    host.snapshotTimestamp = number(row.__value);
  }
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
  // A global address assigned to a real interface of a managed, non-workstation
  // host is company infrastructure even when older agents did not yet mark it
  // through networks.company-public. VPN/tunnel addresses are deliberately
  // excluded by placementAddresses above.
  for (const address of classifiedAddresses) {
    if (!host.isWorkstation && address.zone === "external" && !address.companyPublic) {
      address.companyPublic = true;
      address.companyPublicSource = "managed-interface";
    } else if (address.companyPublic) {
      address.companyPublicSource = "configured";
    }
  }
  host.companyPublic = classifiedAddresses.some((address) => address.companyPublic);
  host.publicAddresses = classifiedAddresses.filter((address) => address.companyPublic);
  host.hasExternalAddress = classifiedAddresses.some((address) => address.zone === "external");
  host.zone = zones.has("internal") && zones.has("external")
    ? "mixed"
    : zones.has("external") ? "external" : "internal";
  host.primaryAddress = choosePrimaryAddress(primaryAddresses, host.zone);
}

// HTTP/TCP targets are explicitly configured discovery scope. Their resolved
// public addresses may be shown as monitored company service entry points, but
// arbitrary Internet peers seen only in sockets are never admitted to the map.
const monitoredPublicTargets = new Map();
for (const row of rowsFor("Y", "resolved_ip")) {
  const ip = text(cell(row, "resolved_ip"), "");
  if (ip && !isInternalIP(ip)) {
    const names = monitoredPublicTargets.get(ip) ?? new Set();
    names.add(text(cell(row, "domain") || cell(row, "site"), ip));
    monitoredPublicTargets.set(ip, names);
  }
}
for (const row of rowsFor("Z", "target_address")) {
  const ip = text(cell(row, "target_address"), "");
  if (ip && !isInternalIP(ip)) {
    const names = monitoredPublicTargets.get(ip) ?? new Set();
    names.add(text(cell(row, "domain") || cell(row, "target_name"), ip));
    monitoredPublicTargets.set(ip, names);
  }
}

function isCompanyInfrastructureEndpoint(ip, hostname, companyPublic = false, stableIdentity = "") {
  if (!ip) {
    return false;
  }
  if (isInternalIP(ip) || companyPublic || monitoredPublicTargets.has(ip)) {
    return true;
  }
  if (uniqueHostForIP(ip) || hostForReference(hostname)) {
    return true;
  }
  // Unknown peers are emitted as ip:<address>. Any other stable identity comes
  // from the configured company host registry or an Atlas agent identity.
  return Boolean(stableIdentity) && !stableIdentity.toLowerCase().startsWith("ip:");
}

const nodesByID = new Map();
const subnetColorAssignments = new Map();

function subnetColorCandidate(subnet, attempt = 0) {
  const key = subnet || "private";
  const palette = ["#0891B2", "#D97706", "#7C3AED", "#2563EB", "#0F766E", "#C2416C"];
  const paletteIndex = (hashIndex(key, palette.length) + attempt) % palette.length;
  if (attempt < palette.length) {
    return palette[paletteIndex];
  }
  const baseHues = [190, 34, 263, 217, 168, 335];
  const cycle = Math.floor(attempt / palette.length);
  return `hsl(${(baseHues[paletteIndex] + cycle * 13) % 360}, ${62 + cycle % 3 * 5}%, ${44 + cycle % 4 * 3}%)`;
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
      const registeredCompanyPublic = companyPublic || (
        normalizedZone === "external" &&
        stableIdentity &&
        !stableIdentity.toLowerCase().startsWith("ip:")
      );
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
        companyPublic: registeredCompanyPublic,
      };
      explicitHost.addresses.push(address);
      explicitHost.primaryAddress = explicitHost.primaryAddress ?? address;
      explicitHost.zone = explicitHost.zone || normalizedZone;
      explicitHost.companyPublic = explicitHost.companyPublic || registeredCompanyPublic;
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

function observedAddressForNode(node, ip) {
  return node?.host?.addresses?.find((address) => address.ip === ip) ?? null;
}

// A managed host can be multihomed. Keep its canonical card, but create an
// address-specific server card when a probe reached a non-primary interface.
// Routing that observation through the aggregate host.zone would otherwise
// send an internal address of a mixed host through the public egress.
function ensureObservedAddressEndpoint(canonicalNode, ip) {
  if (!canonicalNode || !ip || canonicalNode.ip === ip || !canonicalNode.host) {
    return canonicalNode;
  }
  const address = observedAddressForNode(canonicalNode, ip);
  if (!address) {
    return canonicalNode;
  }
  const id = `address:${canonicalNode.host.key}:${ip}`;
  if (!nodesByID.has(id)) {
    nodesByID.set(id, {
      id,
      name: `${canonicalNode.displayName} (${ip})`,
      displayName: canonicalNode.displayName,
      hostname: canonicalNode.hostname,
      ip,
      subnet: address.subnet || (isInternalIP(ip) ? fallbackPrivateSubnet(ip) : ""),
      subnetInferred: Boolean(address.subnetInferred),
      zone: normalizeZone(address.zone, ip),
      companyPublic: Boolean(address.companyPublic),
      category: 4,
      symbolSize: 40,
      itemStyle: {
        color: subnetColor(address.subnet),
        borderColor: isDark ? "#101317" : "#FFFFFF",
        borderWidth: 2,
      },
      host: canonicalNode.host,
      canonicalNodeID: canonicalNode.id,
      isAddressEndpoint: true,
      incoming: 0,
      outgoing: 0,
    });
  }
  return nodesByID.get(id);
}

function ensureUnresolvedProbeEndpoint(observer, targetName) {
  const normalizedName = text(targetName, "unresolved");
  const id = `probe-unresolved:${text(observer, "unknown")}:${normalizedName.toLowerCase()}`;
  if (!nodesByID.has(id)) {
    nodesByID.set(id, {
      id,
      name: normalizedName,
      displayName: normalizedName,
      hostname: normalizedName,
      ip: "",
      subnet: "",
      subnetInferred: false,
      zone: "external",
      companyPublic: false,
      category: 0,
      symbolSize: 24,
      itemStyle: {
        color: STATUS_COLORS.stale,
        borderColor: isDark ? "#101317" : "#FFFFFF",
        borderWidth: 2,
      },
      unresolvedProbe: true,
      incoming: 0,
      outgoing: 0,
    });
  }
  return nodesByID.get(id);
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
  const sourceCompanyPublic = isTrue(cell(row, "source_company_public"));
  const targetCompanyPublic = isTrue(cell(row, "target_company_public"));
  const sourceIdentity = text(cell(row, "source_id"), "");
  const targetIdentity = text(cell(row, "target_id"), "");
  if (
    !isCompanyInfrastructureEndpoint(
      sourceIP, cell(row, "source_host"), sourceCompanyPublic, sourceIdentity
    ) ||
    !isCompanyInfrastructureEndpoint(
      targetIP, cell(row, "target_host"), targetCompanyPublic, targetIdentity
    )
  ) {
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
    sourceCompanyPublic || monitoredPublicTargets.has(sourceIP),
    sourceIdentity
  );
  const targetNode = ensureEndpointNode(
    targetIP,
    cell(row, "target_host"),
    cell(row, "target_zone"),
    cell(row, "target_subnet"),
    observer,
    isTrue(cell(row, "target_local")),
    targetCompanyPublic || monitoredPublicTargets.has(targetIP),
    targetIdentity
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

const reachabilityObservations = [];

function recordReachability(row, kind) {
  const observer = text(cell(row, "observer") || cell(row, "host"), "");
  const observerHost = hostForReference(observer) ??
    ensureHost(cell(row, "host") || observer, row);
  if (!observerHost) {
    return;
  }
  const vantage = text(cell(row, "vantage"), "workstation");
  observerHost.isWorkstation = true;
  observerHost.workstationVantages = observerHost.workstationVantages ?? new Set();
  observerHost.workstationVantages.add(vantage);
  const sourceNode = ensureHostNode(observerHost);
  const targetIP = text(
    kind === "http" ? cell(row, "resolved_ip") : cell(row, "target_address"),
    ""
  );
  const targetName = text(
    kind === "http"
      ? cell(row, "domain") || cell(row, "site")
      : cell(row, "target_name") || cell(row, "domain"),
    targetIP || "unresolved"
  );
  // DNS failures remain available in the site-health dashboard, but an
  // unresolved name is not an infrastructure object and must not become a red
  // topology node.
  if (!targetIP) {
    return;
  }
  const monitoredPublic = !isInternalIP(targetIP);
  const canonicalTargetNode = ensureEndpointNode(
    targetIP,
    targetName,
    monitoredPublic ? "external" : "internal",
    "",
    observer,
    false,
    monitoredPublic
  );
  canonicalTargetNode.monitoredPublicService = monitoredPublic;
  canonicalTargetNode.companyPublic = canonicalTargetNode.companyPublic || monitoredPublic;
  const targetNode = ensureObservedAddressEndpoint(canonicalTargetNode, targetIP);
  if (sourceNode.id === targetNode.id) {
    return;
  }
  const observedAddress = observedAddressForNode(targetNode, targetIP) ??
    observedAddressForNode(canonicalTargetNode, targetIP);
  const targetZone = targetIP
    ? normalizeZone(observedAddress?.zone, targetIP)
    : "unresolved";
  const targetSubnet = targetZone === "internal"
    ? text(observedAddress?.subnet, fallbackPrivateSubnet(targetIP))
    : "";
  const snapshotTimestamp = number(observerHost.snapshotTimestamp);
  const observedAgeSeconds = snapshotTimestamp
    ? Math.max(0, Date.now() / 1000 - snapshotTimestamp)
    : null;
  const discoveryTimestamp = number(
    observerHost.discoveryTimestamps?.get(vantage)
  );
  const discoveryAgeSeconds = discoveryTimestamp
    ? Math.max(0, Date.now() / 1000 - discoveryTimestamp)
    : null;
  reachabilityObservations.push({
    sourceNode,
    targetNode,
    kind,
    success: number(row.__value) > 0,
    protocol: kind === "http" ? text(cell(row, "scheme"), "http") : "tcp",
    port: text(
      kind === "http" ? cell(row, "port") : cell(row, "target_port"),
      kind === "http" && text(cell(row, "scheme"), "http") === "https" ? "443" : "80"
    ),
    name: targetName,
    vantage,
    targetIP,
    targetZone,
    targetSubnet,
    unresolved: false,
    sourceFreshness: timestampFreshness(discoveryTimestamp),
    snapshotTimestamp,
    observedAgeSeconds,
    discoveryTimestamp,
    discoveryAgeSeconds,
    url: text(cell(row, "url"), ""),
    path: text(cell(row, "path"), ""),
    resolver: text(cell(row, "resolver"), ""),
    resolverAddress: text(cell(row, "resolver_address"), ""),
    errorClass: text(cell(row, "error_class"), ""),
  });
}

for (const row of rowsFor("Y", "resolved_ip")) {
  recordReachability(row, "http");
}
for (const row of rowsFor("Z", "target_address")) {
  recordReachability(row, "tcp");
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
  const gatewayRoute = gatewayNode?.gatewayRoutes?.find((route) =>
    route.observer === observer && (route.destinationSubnet === "0.0.0.0/0" || route.destinationSubnet === "::/0")
  ) ?? gatewayNode?.gatewayRoutes?.find((route) => route.observer === observer);
  const flow = {
    protocol: text(cell(row, "protocol"), "all protocols").toLowerCase(),
    targetPort: text(cell(row, "target_port"), "all ports"),
    sourceProcess: text(cell(row, "source_process"), "aggregated"),
    targetProcess: text(cell(row, "target_process"), "aggregated"),
    observer,
    active: number(row.__value),
    transmitBPS: transmitByFlow.get(metricKey(row, flowLabelNames)) ?? 0,
    gatewayIP: gatewayNode?.ip ?? "",
    gatewayInterface: text(cell(row, "gateway_interface"), gatewayRoute?.interface ?? ""),
    egressPublicIP: sourceNode.companyPublic
      ? sourceNode.ip
      : targetNode.companyPublic ? targetNode.ip : "",
    routeOriginID: sourceNode.id,
  };
  const chain = [sourceNode, gatewayNode, targetNode];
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
  const sourceIP = text(cell(row, "source_ip"), "");
  const sourceIdentity = text(cell(row, "source_id"), "");
  const targetIP = text(cell(row, "target_ip"), "");
  const targetIdentity = text(cell(row, "target_id"), "");
  const viaIngressIP = text(cell(row, "via_ingress_ip"), "");
  const viaEgressIP = text(cell(row, "via_egress_ip"), viaIngressIP);
  const viaIdentity = text(cell(row, "via_id"), "");
  if (
    !isCompanyInfrastructureEndpoint(sourceIP, cell(row, "source_host"), false, sourceIdentity) ||
    !isCompanyInfrastructureEndpoint(viaIngressIP || viaEgressIP, cell(row, "via_host"), false, viaIdentity) ||
    !isCompanyInfrastructureEndpoint(targetIP, cell(row, "target_host"), false, targetIdentity)
  ) {
    continue;
  }
  const sourceNode = ensureEndpointNode(
    sourceIP,
    cell(row, "source_host"),
    cell(row, "source_zone"),
    cell(row, "source_subnet"),
    "",
    false,
    false,
    sourceIdentity
  );
  const viaNode = ensureEndpointNode(
    viaIngressIP || viaEgressIP,
    cell(row, "via_host"),
    cell(row, "via_zone"),
    cell(row, "via_subnet"),
    "",
    false,
    false,
    viaIdentity
  );
  const targetNode = ensureEndpointNode(
    targetIP,
    cell(row, "target_host"),
    cell(row, "target_zone"),
    cell(row, "target_subnet"),
    "",
    false,
    false,
    targetIdentity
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

function timestampFreshness(timestamp) {
  if (!timestamp) {
    return "unknown";
  }
  const age = Math.max(0, Date.now() / 1000 - timestamp);
  if (age < 180) {
    return "fresh";
  }
  if (age < 600) {
    return "aging";
  }
  return "stale";
}

function freshnessStatus(host) {
  return timestampFreshness(host?.snapshotTimestamp);
}

function applyDocumentCard(node, accentColor, width = 164) {
  node.accentColor = accentColor;
  node.freshnessStatus = freshnessStatus(node.host);
  node.symbol = "roundRect";
  node.symbolSize = [width, node.role === "workstation" ? 64 : 56];
  node.itemStyle = {
    ...(node.itemStyle ?? {}),
    color: isDark ? "rgba(20, 30, 42, 0.98)" : "rgba(255, 255, 255, 0.98)",
    borderColor: accentColor,
    borderWidth: node.role === "workstation" ? 3 : 2,
    shadowBlur: isDark ? 4 : 8,
    shadowColor: isDark ? "rgba(0,0,0,.35)" : "rgba(15,23,42,.12)",
  };
}

for (const node of nodes) {
  if (node.isGateway) {
    node.role = "gateway";
    node.category = 2;
    applyDocumentCard(node, NODE_COLORS.gateway, 176);
  } else if (node.host?.isWorkstation) {
    node.role = "workstation";
    node.category = 0;
    applyDocumentCard(node, NODE_COLORS.workstation, 188);
  } else if (node.companyPublic) {
    node.role = "company-external";
    node.category = 1;
    applyDocumentCard(node, NODE_COLORS.companyExternal);
  } else if (node.zone === "external" || node.zone === "mixed") {
    node.role = node.host ? "external-agent" : "unmanaged-external";
    node.category = 3;
    if (node.host) {
      applyDocumentCard(node, NODE_COLORS.externalAgent);
    } else {
      node.itemStyle.color = NODE_COLORS.unmanagedExternal;
    }
  } else {
    node.role = "behind-gateway";
    node.category = 3;
    applyDocumentCard(node, subnetColor(node.subnet));
  }
}

for (let index = nodes.length - 1; index >= 0; index -= 1) {
  const node = nodes[index];
  if (
    !node.isGateway &&
    node.role !== "workstation" &&
    (node.zone === "external" || node.zone === "mixed") &&
    !node.companyPublic
  ) {
    nodes.splice(index, 1);
    nodesByID.delete(node.id);
  }
}

for (const node of nodes) {
  if (node.isGateway || node.zone !== "internal") {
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

const networkZonesBySubnet = new Map();
const zoneMembersBySubnet = new Map();
for (const node of nodes.filter((candidate) => candidate.role === "behind-gateway")) {
  const subnet = node.subnet || "private";
  node.subnetGroup = subnet;
  const members = zoneMembersBySubnet.get(subnet) ?? [];
  members.push(node);
  zoneMembersBySubnet.set(subnet, members);
}

// CIDRs are layout metadata on server cards. They are intentionally not
// materialized as large ECharts nodes or zone-member edges.
for (const [subnet, members] of []) {
  members.sort((left, right) => left.id.localeCompare(right.id));
  const accent = subnetColor(subnet);
  const zoneNode = {
    id: `zone:${subnet}`,
    name: subnet,
    displayName: subnet,
    ip: "",
    subnet,
    zone: "internal",
    role: "network-zone",
    nodeType: "network-zone",
    category: 6,
    symbol: "roundRect",
    // Final dimensions are calculated from the rendered member-card sizes in
    // applyDocumentationLayout. Keeping a small provisional size here avoids
    // coupling data collection to the current panel width.
    symbolSize: [220, 136],
    accentColor: accent,
    itemStyle: {
      color: isDark ? "rgba(30, 41, 59, .52)" : "rgba(248, 250, 252, .94)",
      borderColor: accent,
      borderWidth: 1.5,
      borderType: "dashed",
      shadowBlur: 0,
    },
    members: members.map((member) => member.id),
    incoming: 0,
    outgoing: 0,
  };
  nodes.push(zoneNode);
  nodesByID.set(zoneNode.id, zoneNode);
  networkZonesBySubnet.set(subnet, zoneNode);

  const parentGatewayIDs = [...new Set(members.map((member) => member.parentGateway).filter(Boolean))].sort();
  zoneNode.parentGateway = parentGatewayIDs[0] ?? "";
  for (const gatewayID of parentGatewayIDs) {
    links.push({
      id: `topology:${gatewayID}:${zoneNode.id}`,
      kind: "topology",
      topologyRole: "gateway-zone",
      source: gatewayID,
      target: zoneNode.id,
      subnet,
      active: 0,
      transmitBPS: 0,
      label: subnet,
      lineStyle: {
        color: accent,
        opacity: 0.46,
        type: "dashed",
        width: EDGE_WIDTH,
      },
    });
  }
  for (const member of members) {
    member.networkZoneID = zoneNode.id;
    member.subnetGroup = subnet;
    links.push({
      id: `topology:${zoneNode.id}:${member.id}`,
      kind: "topology",
      topologyRole: "zone-member",
      source: zoneNode.id,
      target: member.id,
      subnet,
      active: 0,
      transmitBPS: 0,
      label: subnet,
      symbol: ["none", "none"],
      lineStyle: {
        color: accent,
        opacity: 0.22,
        type: "dashed",
        width: EDGE_WIDTH,
      },
    });
  }
}

for (const workstation of nodes.filter((node) => node.role === "workstation" && node.parentGateway)) {
  links.push({
    id: `topology:workstation:${workstation.id}:${workstation.parentGateway}`,
    kind: "topology",
    topologyRole: "workstation-uplink",
    source: workstation.id,
    target: workstation.parentGateway,
    subnet: workstation.subnet,
    active: 0,
    transmitBPS: 0,
    label: "routed",
    lineStyle: {
      color: NODE_COLORS.workstation,
      opacity: 0.52,
      type: "dashed",
      width: EDGE_WIDTH,
    },
  });
}

for (const publicNode of nodes.filter((node) => node.companyPublic && node.host)) {
  const observerID = publicNode.host.hostID;
  const publicInterfaces = new Set(
    (publicNode.host.publicAddresses ?? []).map((address) => address.interface).filter(Boolean)
  );
  const candidates = nodes.filter((node) => node.isGateway)
    .flatMap((gateway) => (gateway.gatewayRoutes ?? [])
      .filter((route) =>
        route.observer === observerID &&
        publicInterfaces.has(route.interface) &&
        (route.destinationSubnet === "0.0.0.0/0" || route.destinationSubnet === "::/0")
      )
      .map((route) => ({ gateway, route })))
    .sort((left, right) =>
      left.route.routeMetric - right.route.routeMetric ||
      left.gateway.id.localeCompare(right.gateway.id)
    );
  const mappedGateway = candidates[0]?.gateway;
  if (!mappedGateway || mappedGateway.id === publicNode.id) {
    continue;
  }
  links.push({
    id: `topology:public-egress:${mappedGateway.id}:${publicNode.id}`,
    kind: "topology",
    topologyRole: "public-egress",
    source: mappedGateway.id,
    target: publicNode.id,
    subnet: publicNode.ip,
    active: 0,
    transmitBPS: 0,
    label: "confirmed public egress",
    symbol: ["none", "none"],
    lineStyle: {
      color: NODE_COLORS.companyExternal,
      opacity: 0.42,
      type: "solid",
      width: EDGE_WIDTH,
    },
  });
}

// Never create a global gateway-to-public cross-product. Public links are
// added only by a concrete flow/probe or an interface/default-route mapping.
if (false && companyEgressNodes.length === 1) {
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

const reachabilitySegments = new Map();
for (const observation of reachabilityObservations) {
  const { sourceNode, targetNode } = observation;
  const chain = [sourceNode];
  const sourceGateway = sourceNode.parentGateway
    ? nodesByID.get(sourceNode.parentGateway)
    : preferredGatewayForSubnet(sourceNode.subnet, sourceNode.host?.hostID ?? "");
  if (sourceGateway) {
    chain.push(sourceGateway);
  }
  if (observation.unresolved) {
    // DNS failures have no address to place behind a public or private route.
    // Keep the logical failed target visible after the workstation uplink.
  } else if (observation.targetZone === "internal") {
    const routedTargetSubnet = text(
      targetNode.subnet,
      observation.targetSubnet
    );
    const targetGateway = targetNode.parentGateway
      ? nodesByID.get(targetNode.parentGateway)
      : preferredGatewayForSubnet(
        routedTargetSubnet,
        sourceNode.host?.hostID ?? ""
      );
    if (targetGateway && targetGateway.id !== sourceGateway?.id) {
      chain.push(targetGateway);
    }
    const targetZoneNode = targetNode.networkZoneID
      ? nodesByID.get(targetNode.networkZoneID)
      : networkZonesBySubnet.get(routedTargetSubnet);
    if (targetZoneNode) {
      chain.push(targetZoneNode);
    }
  }
  chain.push(targetNode);

  const uniqueChain = chain.filter((node, index, items) =>
    node && items.findIndex((candidate) => candidate?.id === node.id) === index
  );
  const routeID = `probe-route:${sourceNode.id}:${targetNode.id}`;
  for (let index = 0; index < uniqueChain.length - 1; index += 1) {
    const source = uniqueChain[index];
    const target = uniqueChain[index + 1];
    const key = `${source.id}\u001f${target.id}`;
    let segment = reachabilitySegments.get(key);
    if (!segment) {
      segment = {
        source: source.id,
        target: target.id,
        successes: 0,
        failures: 0,
        currentSuccesses: 0,
        currentFailures: 0,
        staleEvidence: 0,
        evidence: [],
        routeOrigins: new Set(),
      };
      reachabilitySegments.set(key, segment);
    }
    if (observation.success) {
      segment.successes += 1;
    } else {
      segment.failures += 1;
    }
    // Discovery runs every five minutes by default. Both the fresh (<3m) and
    // aging (<10m) bands are current enough to describe the latest bounded
    // probe pass; only >=10m/unknown evidence is demoted to stale context.
    if (observation.sourceFreshness === "fresh" || observation.sourceFreshness === "aging") {
      if (observation.success) {
        segment.currentSuccesses += 1;
      } else {
        segment.currentFailures += 1;
      }
    } else {
      segment.staleEvidence += 1;
    }
    segment.evidence.push(observation);
    segment.routeOrigins.add(routeID);
  }
}

for (const segment of reachabilitySegments.values()) {
  const status = segment.currentSuccesses > 0 && segment.currentFailures > 0
    ? "mixed"
    : segment.currentSuccesses > 0
      ? "reachable"
      : segment.currentFailures > 0 ? "failed" : "stale";
  const color = status === "reachable"
    ? STATUS_COLORS.fresh
    : status === "mixed"
      ? STATUS_COLORS.aging
      : status === "failed" ? STATUS_COLORS.stale : STATUS_COLORS.unknown;
  const labels = [...new Set(segment.evidence.map((item) => `${item.protocol}:${item.port}`))].sort();
  links.push({
    id: `reachability:${segment.source}:${segment.target}`,
    kind: "reachability",
    source: segment.source,
    target: segment.target,
    status,
    successes: segment.successes,
    failures: segment.failures,
    currentSuccesses: segment.currentSuccesses,
    currentFailures: segment.currentFailures,
    staleEvidence: segment.staleEvidence,
    evidence: segment.evidence,
    routeOrigins: [...segment.routeOrigins].sort(),
    active: segment.successes,
    transmitBPS: 0,
    label: labels.length <= 2 ? labels.join(", ") : `${labels.length} probes`,
    lineStyle: {
      color,
      opacity: status === "stale" ? 0.58 : 0.9,
      type: status === "failed" ? "dashed" : status === "stale" ? "dotted" : "solid",
      width: 2.4,
      shadowBlur: status === "reachable" ? 5 : 0,
      shadowColor: color,
    },
  });
}

// Hard company-only invariant. A gateway is never allowed to point at an
// external node unless that address is explicitly established as company
// infrastructure. Unknown Internet peers and unresolved names never survive
// into the graph, even when old Prometheus series are still retained.
const infrastructureLinks = links.filter((link) => {
  const source = nodesByID.get(link.source);
  const target = nodesByID.get(link.target);
  if (!source || !target || source.unresolvedProbe || target.unresolvedProbe) {
    return false;
  }
  const unmanagedExternal = (node) =>
    (node.zone === "external" || node.zone === "mixed") &&
    !node.companyPublic &&
    !node.isGateway &&
    node.role !== "workstation";
  if (unmanagedExternal(source) || unmanagedExternal(target)) {
    return false;
  }
  if (source.isGateway && target.zone === "external" && !target.companyPublic) {
    return false;
  }
  if (target.isGateway && source.zone === "external" && !source.companyPublic) {
    return false;
  }
  return true;
});

// One visual line per infrastructure pair. Directions, protocols, ports,
// rates, probe status, and inference evidence remain in mergedLinks/tooltips.
const linksByPair = new Map();
for (const link of infrastructureLinks) {
  const endpoints = [link.source, link.target].sort();
  const key = endpoints.join("\u001f");
  const group = linksByPair.get(key) ?? [];
  group.push(link);
  linksByPair.set(key, group);
}
const kindPriority = { reachability: 0, direct: 1, inferred: 2, topology: 3 };
links.length = 0;
for (const [key, group] of linksByPair) {
  group.sort((left, right) =>
    (kindPriority[left.kind] ?? 9) - (kindPriority[right.kind] ?? 9) ||
    left.id.localeCompare(right.id)
  );
  const primary = { ...group[0] };
  primary.id = `pair:${key}`;
  primary.mergedLinks = group;
  primary.mergedKinds = [...new Set(group.map((link) => link.kind))].sort();
  primary.routeOrigins = [...new Set(group.flatMap((link) => link.routeOrigins ?? []))].sort();
  primary.active = group.reduce((sum, link) => sum + Math.max(0, number(link.active)), 0);
  primary.transmitBPS = group.reduce((sum, link) => sum + Math.max(0, number(link.transmitBPS)), 0);
  primary.directions = [...new Set(group.map((link) => `${link.source}\u2192${link.target}`))].sort();
  primary.symbol = ["none", "none"];
  primary.lineStyle = {
    ...(primary.lineStyle ?? {}),
    curveness: 0,
  };
  links.push(primary);
}

const directedLinks = new Map();
for (const link of links) {
  const key = `${link.source}\u001f${link.target}`;
  const group = directedLinks.get(key) ?? [];
  group.push(link);
  directedLinks.set(key, group);
}
const directedLinkKeys = new Set(directedLinks.keys());
for (const group of directedLinks.values()) {
  const kindOrder = { reachability: 0, direct: 1, inferred: 2, topology: 3 };
  group.sort((left, right) =>
    (kindOrder[left.kind] ?? 9) - (kindOrder[right.kind] ?? 9) ||
    left.id.localeCompare(right.id)
  );
  const reverseExists = directedLinkKeys.has(
    `${group[0].target}\u001f${group[0].source}`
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

let initialGraphZoom = 1;

function applyDocumentationLayout() {
  const workstations = nodes.filter((node) => node.role === "workstation")
    .sort((left, right) => left.id.localeCompare(right.id));
  const internet = nodes.filter((node) => node.role === "unmanaged-external")
    .sort((left, right) => left.id.localeCompare(right.id));
  const edgeNodes = nodes.filter((node) =>
    node.role === "external-agent" || node.role === "company-external"
  ).sort((left, right) => left.id.localeCompare(right.id));
  const gateways = nodes.filter((node) => node.role === "gateway")
    .sort((left, right) => {
      const leftIP = ipv4Number(left.ip);
      const rightIP = ipv4Number(right.ip);
      return leftIP !== null && rightIP !== null
        ? leftIP - rightIP || left.id.localeCompare(right.id)
        : left.id.localeCompare(right.id);
    });
  const zones = nodes.filter((node) => node.role === "network-zone")
    .sort((left, right) => compareSubnetNames(left.subnet, right.subnet));

  workstations.forEach((node, index) => {
    node.x = -980;
    node.y = (index - (workstations.length - 1) / 2) * 150;
    node.tier = "entry";
  });

  const internetColumns = Math.min(8, Math.max(1, Math.ceil(Math.sqrt(internet.length * 1.8))));
  internet.forEach((node, index) => {
    const row = Math.floor(index / internetColumns);
    const column = index % internetColumns;
    node.x = -1080 + column * 54;
    node.y = -520 + row * 48;
    node.symbolSize = Math.min(18, Math.max(9, number(node.symbolSize)));
    node.tier = "unmanaged-external";
  });

  edgeNodes.forEach((node, index) => {
    node.x = -640;
    node.y = (index - (edgeNodes.length - 1) / 2) * 150;
    node.tier = "edge";
  });

  gateways.forEach((node, index) => {
    node.x = -260;
    node.y = (index - (gateways.length - 1) / 2) * 170;
    node.tier = "transit";
    node.gatewayTree = index;
  });

  const servers = nodes.filter((node) => node.role === "behind-gateway")
    .sort((left, right) =>
      compareSubnetNames(left.subnetGroup || left.subnet, right.subnetGroup || right.subnet) ||
      left.id.localeCompare(right.id)
    );
  const serverGroups = new Map();
  for (const server of servers) {
    const subnet = server.subnetGroup || server.subnet || "private";
    const members = serverGroups.get(subnet) ?? [];
    members.push(server);
    serverGroups.set(subnet, members);
  }
  const serverColumns = chartWidth >= 1500 ? 3 : chartWidth >= 980 ? 2 : 1;
  const serverLayouts = [];
  let serverRow = 0;
  for (const [subnet, members] of [...serverGroups.entries()]
    .sort(([left], [right]) => compareSubnetNames(left, right))) {
    members.forEach((server, index) => {
      serverLayouts.push({
        server,
        subnet,
        row: serverRow + Math.floor(index / serverColumns),
        column: index % serverColumns,
      });
    });
    serverRow += Math.max(1, Math.ceil(members.length / serverColumns)) + 1;
  }
  const serverRowCount = Math.max(1, serverRow - 1);
  for (const layout of serverLayouts) {
    layout.server.x = 160 + layout.column * 210;
    layout.server.y = (layout.row - (serverRowCount - 1) / 2) * 92;
    layout.server.tier = "server";
    layout.server.subnetGroup = layout.subnet;
  }

  const networkSectionWidth = Math.max(220, chartWidth * 0.44 - 40);
  const zoneColumnGap = 52;
  const zoneRowGap = 64;
  const minimumZoneWidth = 204;
  const zoneColumns = Math.max(1, Math.min(
    2,
    Math.floor((networkSectionWidth + zoneColumnGap) /
      (minimumZoneWidth + zoneColumnGap))
  ));
  const availableZoneWidth = Math.max(
    minimumZoneWidth,
    (networkSectionWidth - (zoneColumns - 1) * zoneColumnGap) / zoneColumns
  );
  const zoneLayouts = zones.map((zoneNode, zoneIndex) => {
    const members = (zoneNode.members ?? [])
      .map((id) => nodesByID.get(id))
      .filter(Boolean)
      .sort((left, right) => left.id.localeCompare(right.id));
    const memberWidths = members.map((member) =>
      Array.isArray(member.symbolSize) ? number(member.symbolSize[0]) : number(member.symbolSize)
    );
    const memberHeights = members.map((member) =>
      Array.isArray(member.symbolSize) ? number(member.symbolSize[1]) : number(member.symbolSize)
    );
    const memberWidth = Math.max(164, ...memberWidths);
    const memberHeight = Math.max(56, ...memberHeights);
    const paddingX = 18;
    const headerHeight = 48;
    const paddingBottom = 18;
    const memberGapX = 18;
    const memberGapY = 24;
    const maximumMemberColumns = Math.max(1, Math.floor(
      (availableZoneWidth - paddingX * 2 + memberGapX) /
        (memberWidth + memberGapX)
    ));
    const memberColumns = Math.max(1, Math.min(
      2,
      members.length || 1,
      maximumMemberColumns
    ));
    const memberRows = Math.max(1, Math.ceil(members.length / memberColumns));
    const contentWidth = memberColumns * memberWidth +
      Math.max(0, memberColumns - 1) * memberGapX;
    const contentHeight = memberRows * memberHeight +
      Math.max(0, memberRows - 1) * memberGapY;
    const width = Math.max(minimumZoneWidth, contentWidth + paddingX * 2);
    const height = Math.max(136, headerHeight + contentHeight + paddingBottom);
    zoneNode.symbolSize = [width, height];
    zoneNode.layoutGeometry = {
      width,
      height,
      memberWidth,
      memberHeight,
      memberColumns,
      memberRows,
      memberGapX,
      memberGapY,
      headerHeight,
    };
    return {
      zoneNode,
      zoneIndex,
      members,
      column: zoneIndex % zoneColumns,
      row: Math.floor(zoneIndex / zoneColumns),
      ...zoneNode.layoutGeometry,
    };
  });

  const zoneRowCount = Math.max(1, Math.ceil(zoneLayouts.length / zoneColumns));
  const rowHeights = Array.from({ length: zoneRowCount }, (_, row) =>
    Math.max(136, ...zoneLayouts.filter((layout) => layout.row === row)
      .map((layout) => layout.height))
  );
  const columnWidths = Array.from({ length: zoneColumns }, (_, column) =>
    Math.max(minimumZoneWidth, ...zoneLayouts.filter((layout) => layout.column === column)
      .map((layout) => layout.width))
  );
  const totalZoneHeight = rowHeights.reduce((sum, height) => sum + height, 0) +
    Math.max(0, rowHeights.length - 1) * zoneRowGap;
  const rowCenters = [];
  let rowTop = -totalZoneHeight / 2;
  for (const rowHeight of rowHeights) {
    rowCenters.push(rowTop + rowHeight / 2);
    rowTop += rowHeight + zoneRowGap;
  }
  const columnCenters = [];
  let columnLeft = 220;
  for (const columnWidth of columnWidths) {
    columnCenters.push(columnLeft + columnWidth / 2);
    columnLeft += columnWidth + zoneColumnGap;
  }

  for (const layout of zoneLayouts) {
    const {
      zoneNode, zoneIndex, members, column, row, width, height,
      memberWidth, memberHeight, memberColumns, memberRows,
      memberGapX, memberGapY, headerHeight,
    } = layout;
    zoneNode.x = columnCenters[column];
    zoneNode.y = rowCenters[row];
    zoneNode.tier = "network-zone";
    zoneNode.subnetGroup = zoneNode.subnet;
    zoneNode.subnetCluster = zoneIndex;
    zoneNode.gatewayTree = gateways.findIndex((gateway) => gateway.id === zoneNode.parentGateway);

    const firstMemberY = zoneNode.y - height / 2 + headerHeight + memberHeight / 2;
    members.forEach((member, memberIndex) => {
      const memberRow = Math.floor(memberIndex / memberColumns);
      const memberColumn = memberIndex % memberColumns;
      const membersInRow = Math.min(
        memberColumns,
        members.length - memberRow * memberColumns
      );
      member.x = zoneNode.x +
        (memberColumn - (membersInRow - 1) / 2) * (memberWidth + memberGapX);
      member.y = firstMemberY + memberRow * (memberHeight + memberGapY);
      member.tier = "server";
      member.gatewayTree = zoneNode.gatewayTree;
      member.subnetCluster = zoneIndex;
      member.subnetGroup = zoneNode.subnet;
    });

    // These bounds are useful both to tests and to hover code; every member
    // centre plus half of its symbol must stay within this rectangle.
    zoneNode.layoutBounds = {
      left: zoneNode.x - width / 2,
      right: zoneNode.x + width / 2,
      top: zoneNode.y - height / 2,
      bottom: zoneNode.y + height / 2,
      memberRows,
    };
  }

  const positioned = new Set([
    ...workstations, ...internet, ...edgeNodes, ...gateways, ...zones, ...servers,
    ...zones.flatMap((zone) => (zone.members ?? []).map((id) => nodesByID.get(id)).filter(Boolean)),
  ].map((node) => node.id));
  const fallback = nodes.filter((node) => !positioned.has(node.id))
    .sort((left, right) => left.id.localeCompare(right.id));
  fallback.forEach((node, index) => {
    node.x = 180 + (index % 4) * 190;
    node.y = 520 + Math.floor(index / 4) * 110;
    node.tier = "unplaced";
  });

  const plottedNodes = nodes.filter((node) =>
    Number.isFinite(node.x) && Number.isFinite(node.y)
  );
  if (plottedNodes.length > 1) {
    const centerWidth = Math.max(...plottedNodes.map((node) => node.x)) -
      Math.min(...plottedNodes.map((node) => node.x));
    const centerHeight = Math.max(...plottedNodes.map((node) => node.y)) -
      Math.min(...plottedNodes.map((node) => node.y));
    const plotWidth = Math.max(1, chartWidth - Math.min(90, chartWidth * 0.07) -
      Math.min(220, chartWidth * 0.22));
    const plotHeight = Math.max(1, chartHeight - 170);
    const baseScaleX = plotWidth / Math.max(1, centerWidth);
    const baseScaleY = plotHeight / Math.max(1, centerHeight);
    let requiredZoom = 1;
    const sizeOf = (node) => Array.isArray(node.symbolSize)
      ? node.symbolSize.map(number)
      : [number(node.symbolSize), number(node.symbolSize)];
    const requirePairSeparation = (left, right) => {
      const [leftWidth, leftHeight] = sizeOf(left);
      const [rightWidth, rightHeight] = sizeOf(right);
      const deltaX = Math.abs(left.x - right.x);
      const deltaY = Math.abs(left.y - right.y);
      const requiredX = deltaX > 0
        ? (leftWidth / 2 + rightWidth / 2 + 4) / (deltaX * baseScaleX)
        : Infinity;
      const requiredY = deltaY > 0
        ? (leftHeight / 2 + rightHeight / 2 + 4) / (deltaY * baseScaleY)
        : Infinity;
      requiredZoom = Math.max(requiredZoom, Math.min(requiredX, requiredY));
    };
    for (let leftIndex = 0; leftIndex < zones.length; leftIndex += 1) {
      for (let rightIndex = leftIndex + 1; rightIndex < zones.length; rightIndex += 1) {
        requirePairSeparation(zones[leftIndex], zones[rightIndex]);
      }
    }
    for (const zoneNode of zones) {
      const members = (zoneNode.members ?? [])
        .map((id) => nodesByID.get(id))
        .filter(Boolean);
      for (let leftIndex = 0; leftIndex < members.length; leftIndex += 1) {
        for (let rightIndex = leftIndex + 1; rightIndex < members.length; rightIndex += 1) {
          requirePairSeparation(members[leftIndex], members[rightIndex]);
        }
      }
    }
    initialGraphZoom = Math.min(6, Math.max(1, requiredZoom));
  }

  for (const node of nodes) {
    if (node.role === "network-zone") {
      node.label = { show: true, position: "top", distance: -26 };
    } else if (node.role === "unmanaged-external") {
      node.label = { show: false, position: "bottom" };
    } else {
      node.label = { show: true, position: "inside" };
    }
  }
}

applyDocumentationLayout();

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
  if (node?.nodeType === "network-zone") {
    const members = (node.members ?? []).map((id) => nodesByID.get(id)).filter(Boolean);
    return [
      `<strong>Network ${escapeHtml(node.subnet)}</strong>`,
      node.parentGateway
        ? `Gateway: ${escapeHtml(nodesByID.get(node.parentGateway)?.displayName ?? node.parentGateway)}`
        : "Gateway: not observed",
      `Servers / endpoints: ${escapeHtml(members.length)}`,
      ...members.slice(0, 16).map((member) =>
        `${escapeHtml(member.displayName)}${member.ip ? ` (${escapeHtml(member.ip)})` : ""}`
      ),
      members.length > 16 ? `+${members.length - 16} more` : "",
    ].filter(Boolean).join("<br/>");
  }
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
      node.unresolvedProbe ? "Address: unresolved by DNS" : `IP: ${escapeHtml(node.ip)}`,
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
    node.isAddressEndpoint
      ? `Observed interface address: ${escapeHtml(node.ip)}${node.canonicalNodeID ? ` | canonical card ${escapeHtml(node.canonicalNodeID)}` : ""}`
      : "",
    host.hostname !== host.hostID ? `DNS name: ${escapeHtml(host.hostname)}` : "",
    `Type: ${escapeHtml(node.role)}`,
    `Agent data: ${escapeHtml(node.freshnessStatus ?? "unknown")}`,
    `Zone: ${escapeHtml(node.zone || host.zone)}`,
    node.isAddressEndpoint && node.subnet
      ? `Observed subnet: ${escapeHtml(node.subnet)}`
      : "",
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

function reachabilityLinkTooltip(item) {
  const source = nodesByID.get(item.source);
  const target = nodesByID.get(item.target);
  const rows = (item.evidence ?? []).slice(0, 20).map((observation) => {
    const endpoint = [
      observation.name,
      observation.targetIP ? `(${observation.targetIP})` : "(DNS unresolved)",
      `${observation.protocol}:${observation.port}`,
    ].filter(Boolean).join(" ");
    const resolver = observation.resolver || observation.resolverAddress
      ? ` | DNS ${observation.resolver || "resolver"}${observation.resolverAddress ? ` @ ${observation.resolverAddress}` : ""}`
      : "";
    const requestPath = observation.url || observation.path
      ? ` | ${observation.url || observation.path}`
      : "";
    const freshness = observation.sourceFreshness === "fresh"
      ? "fresh discovery"
      : `${observation.sourceFreshness} discovery evidence${observation.discoveryAgeSeconds === null ? "" : ` (${formatDuration(observation.discoveryAgeSeconds)} old)`}`;
    const agentAge = observation.observedAgeSeconds === null
      ? "agent snapshot age unknown"
      : `agent snapshot ${formatDuration(observation.observedAgeSeconds)} old`;
    return `${observation.success ? "reachable" : "probe failed"}: ${escapeHtml(endpoint)} ` +
      `from ${escapeHtml(observation.vantage)} | ${escapeHtml(freshness)} | ${escapeHtml(agentAge)}` +
      `${escapeHtml(resolver)}${escapeHtml(requestPath)}`;
  });
  return [
    `<strong>Workstation reachability: ${escapeHtml(item.status)}</strong>`,
    `${escapeHtml(source?.displayName ?? item.source)} &rarr; ${escapeHtml(target?.displayName ?? item.target)}`,
    `Current successful probes: ${escapeHtml(item.currentSuccesses)} | current failed probes: ${escapeHtml(item.currentFailures)}`,
    item.staleEvidence ? `Stale/unknown observations ignored for status: ${escapeHtml(item.staleEvidence)}` : "",
    ...rows,
    (item.evidence?.length ?? 0) > rows.length ? `+${item.evidence.length - rows.length} more` : "",
    item.status === "failed" ? "Access was not confirmed for these endpoints; this does not prove the whole server is down." : "",
    item.status === "stale" ? "No fresh probe evidence is available; the previous result is shown only as stale context." : "",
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
  if (item.topologyRole === "workstation-uplink") {
    return [
      "<strong>Workstation routed uplink</strong>",
      `${escapeHtml(source?.displayName ?? item.source)} &rarr; ${escapeHtml(target?.displayName ?? item.target)}`,
      `Source subnet: ${escapeHtml(item.subnet)}`,
      "Source: route tables reported by Atlas agents",
    ].join("<br/>");
  }
  if (item.topologyRole === "gateway-zone" || item.topologyRole === "zone-member") {
    return [
      `<strong>${item.topologyRole === "gateway-zone" ? "Routed network" : "Network membership"}</strong>`,
      `${escapeHtml(source?.displayName ?? item.source)} &rarr; ${escapeHtml(target?.displayName ?? item.target)}`,
      `Subnet: ${escapeHtml(item.subnet)}`,
      "Source: route and interface evidence reported by Atlas agents",
    ].join("<br/>");
  }
  if (item.topologyRole === "public-egress") {
    return [
      "<strong>Gateway public egress</strong>",
      `${escapeHtml(source?.displayName ?? item.source)} &rarr; ${escapeHtml(target?.displayName ?? item.target)}`,
      `Public IP: ${escapeHtml(target?.ip ?? item.subnet)}`,
      "Evidence: managed public interface and matching observer default route",
    ].join("<br/>");
  }
  return [
    "<strong>Gateway subnet placement</strong>",
    `${escapeHtml(source?.displayName ?? item.source)} &rarr; ${escapeHtml(target?.displayName ?? item.target)}`,
    `Subnet: ${escapeHtml(item.subnet)}`,
    "Source: route tables reported by Atlas agents",
  ].join("<br/>");
}

function infrastructurePairTooltip(item) {
  const parts = [];
  const seen = new Set();
  for (const evidence of item.mergedLinks ?? [item]) {
    const signature = `${evidence.kind}:${evidence.id}`;
    if (seen.has(signature)) {
      continue;
    }
    seen.add(signature);
    if (evidence.kind === "reachability") {
      parts.push(reachabilityLinkTooltip(evidence));
    } else if (evidence.kind === "direct") {
      parts.push(directLinkTooltip(evidence));
    } else if (evidence.kind === "inferred") {
      parts.push(inferredLinkTooltip(evidence));
    } else if (evidence.kind === "topology") {
      parts.push(topologyLinkTooltip(evidence));
    }
  }
  return parts.join("<hr style=\"border:0;border-top:1px solid rgba(148,163,184,.35);margin:8px 0\">");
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
      // CIDR cards are large background containers. Treating their full area
      // as a foreground node would steal hover events from probe edges and
      // server cards rendered inside the container.
      if (node.role === "network-zone") {
        continue;
      }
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
    let dataIndex = 0;
    data?.eachItemGraphicEl?.((symbolElement) => {
      const node = nodes[dataIndex];
      dataIndex += 1;
      const targetZLevel = node?.role === "network-zone" ? 1 : NODE_ZLEVEL;
      const targetZ = node?.role === "network-zone" ? 1 : NODE_Z;
      const targetZ2 = node?.role === "network-zone" ? 1 : NODE_Z2;
      const symbolPath = symbolElement?.getSymbolPath?.() ??
        symbolElement?.childAt?.(0);
      if (
        symbolPath && (
          number(symbolPath.zlevel) !== targetZLevel ||
          number(symbolPath.z) !== targetZ ||
          number(symbolPath.z2) !== targetZ2
        )
      ) {
        symbolPath.zlevel = targetZLevel;
        symbolPath.z = targetZ;
        symbolPath.z2 = targetZ2;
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

const workstationSubnets = [...new Set(
  nodes.filter((node) => node.role === "workstation")
    .map((node) => node.subnet)
    .filter(Boolean)
)].sort(compareSubnetNames);
const workstationSectionTitle = `МОЙ ПК / ${workstationSubnets.length
  ? workstationSubnets.slice(0, 2).join(" + ")
  : "VANTAGE"}`;

return {
  animation: false,
  backgroundColor: isDark ? "#0F1720" : "#F8FAFC",
  legend: {
    type: "scroll",
    bottom: 2,
    left: "center",
    width: Math.max(220, chartWidth - 32),
    itemWidth: 14,
    itemHeight: 9,
    textStyle: { color: mutedColor, fontSize: 10 },
    data: ["Workstation", "Company public", "Gateway", "Server"],
  },
  graphic: [
    {
      type: "rect",
      left: 12,
      top: 48,
      z: -20,
      silent: true,
      shape: { width: chartWidth * 0.24, height: Math.max(260, chartHeight - 112), r: 12 },
      style: { fill: isDark ? "rgba(8,145,178,.055)" : "rgba(207,250,254,.42)", stroke: NODE_COLORS.workstation, lineWidth: 1.2, lineDash: [6, 5] },
    },
    {
      type: "text",
      left: 28,
      top: 62,
      z: 100,
      zlevel: 20,
      silent: true,
      style: { text: workstationSectionTitle, fill: NODE_COLORS.workstation, fontSize: 12, fontWeight: 700 },
    },
    {
      type: "rect",
      left: chartWidth * 0.265,
      top: 48,
      z: -20,
      silent: true,
      shape: { width: chartWidth * 0.27, height: Math.max(260, chartHeight - 112), r: 12 },
      style: { fill: sectionFill, stroke: sectionBorderColor, lineWidth: 1.2, lineDash: [6, 5] },
    },
    {
      type: "text",
      left: chartWidth * 0.28,
      top: 62,
      z: 100,
      zlevel: 20,
      silent: true,
      style: { text: "МАРШРУТИЗАЦИЯ / TRANSIT", fill: mutedColor, fontSize: 12, fontWeight: 700 },
    },
    {
      type: "rect",
      right: 12,
      top: 48,
      z: -20,
      silent: true,
      shape: { width: chartWidth * 0.44, height: Math.max(260, chartHeight - 112), r: 12 },
      style: { fill: isDark ? "rgba(124,58,237,.045)" : "rgba(245,243,255,.55)", stroke: isDark ? "rgba(167,139,250,.42)" : "rgba(124,58,237,.3)", lineWidth: 1.2, lineDash: [6, 5] },
    },
    {
      type: "text",
      right: chartWidth * 0.34,
      top: 62,
      z: 100,
      zlevel: 20,
      silent: true,
      style: { text: "СЕТИ И СЕРВЕРЫ", fill: isDark ? "#A78BFA" : "#6D28D9", fontSize: 12, fontWeight: 700 },
    },
    {
      type: "text",
      left: 16,
      top: 14,
      z: 100,
      zlevel: 20,
      silent: true,
      style: {
        text: "{ok|—} reachable   {mixed|—} mixed   {failed|—} probe failed   {stale|···} stale evidence   {flow|—} company activity (details on hover)",
        fill: mutedColor,
        fontSize: 11,
        lineHeight: 16,
        rich: {
          ok: { fill: STATUS_COLORS.fresh, fontWeight: 700 },
          mixed: { fill: STATUS_COLORS.aging, fontWeight: 700 },
          failed: { fill: STATUS_COLORS.stale, fontWeight: 700 },
          stale: { fill: STATUS_COLORS.unknown, fontWeight: 700 },
          flow: { fill: "#64748B", fontWeight: 700 },
          path: { fill: "#4C9AFF", fontWeight: 700 },
        },
      },
    },
  ].filter((item) => item.type === "text" && item.top === 14),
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
        if (params.data.mergedLinks) {
          return infrastructurePairTooltip(params.data);
        }
        if (params.data.kind === "reachability") {
          return reachabilityLinkTooltip(params.data);
        }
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
      left: Math.min(90, chartWidth * 0.07),
      right: Math.min(220, chartWidth * 0.22),
      top: 105,
      bottom: 65,
      roam: true,
      draggable: false,
      zoom: initialGraphZoom,
      nodeScaleRatio: 0,
      scaleLimit: { min: 0.65, max: Math.max(6, initialGraphZoom) },
      data: nodes,
      links,
      categories: [
        { name: "Workstation", itemStyle: { color: NODE_COLORS.workstation } },
        { name: "Company public", itemStyle: { color: NODE_COLORS.companyExternal } },
        { name: "Gateway", itemStyle: { color: NODE_COLORS.gateway } },
        { name: "Server", itemStyle: { color: NODE_COLORS.behindGateway } },
      ],
      edgeSymbol: ["none", "none"],
      edgeSymbolSize: [0, 0],
      label: {
        show: true,
        position: "inside",
        distance: 0,
        color: textColor,
        fontSize: 11,
        formatter: (params) => {
          const node = params.data;
          if (node.role === "network-zone") {
            return `{zone|СЕТЬ / ${node.subnet}}\n{zoneMeta|${node.members?.length ?? 0} узл.}`;
          }
          if (node.role === "unmanaged-external") {
            return node.ip || node.displayName;
          }
          const prefix = node.role === "workstation" ? "МОЙ ПК · " : "";
          const name = String(node.displayName || node.ip || "unknown");
          const clipped = name.length > 24 ? `${name.slice(0, 22)}…` : name;
          const meta = node.ip || node.subnet || node.role;
          return `{title|${prefix}${clipped}}\n{meta|${meta}}`;
        },
        rich: {
          fresh: { color: STATUS_COLORS.fresh, fontSize: 12 },
          aging: { color: STATUS_COLORS.aging, fontSize: 12 },
          stale: { color: STATUS_COLORS.stale, fontSize: 12 },
          unknown: { color: STATUS_COLORS.unknown, fontSize: 12 },
          title: { color: textColor, fontSize: 11, fontWeight: 700, lineHeight: 18 },
          meta: { color: mutedColor, fontSize: 10, lineHeight: 15 },
          zone: { color: textColor, fontSize: 11, fontWeight: 700, lineHeight: 17 },
          zoneMeta: { color: mutedColor, fontSize: 10, lineHeight: 14 },
        },
      },
      edgeLabel: {
        show: false,
        color: mutedColor,
        fontSize: 10,
        backgroundColor: panelColor,
        padding: [2, 4],
        borderRadius: 2,
        formatter: (params) => {
          if (params.data.kind === "reachability") {
            return params.data.status === "stale"
              ? `stale · ${params.data.label}`
              : params.data.label;
          }
          return "";
        },
      },
      emphasis: {
        focus: "none",
        lineStyle: { opacity: 1, width: EDGE_WIDTH },
        label: { show: true },
        edgeLabel: {
          show: true,
          formatter: (params) => params.data.label ?? "",
        },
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
