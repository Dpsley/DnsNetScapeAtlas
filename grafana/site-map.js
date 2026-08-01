const frames = context.panel.data.series ?? [];
const isDark = context.grafana.theme?.isDark ?? true;
const textColor = isDark ? "#D8D9DA" : "#24292F";
const mutedColor = isDark ? "#A6A8AB" : "#57606A";
const panelColor = isDark ? "rgba(24,27,31,.96)" : "rgba(255,255,255,.97)";

const COLORS = {
  host: "#26C6DA",
  healthy: "#3BA272",
  degraded: "#E0A72E",
  failed: "#D95F59",
  domain: "#8E6CEF",
  ip: "#2979FF",
  vhost: "#00A6A6",
  backend: "#7C8A97",
  service: "#B66DFF",
};

function fieldValue(field, index) {
  if (!field?.values) {
    return undefined;
  }
  return typeof field.values.get === "function"
    ? field.values.get(index)
    : field.values[index];
}

function frameLength(frame) {
  if (Number.isFinite(frame.length)) {
    return frame.length;
  }
  return frame.fields.reduce((length, field) =>
    Math.max(length, field.values?.length ?? field.values?.buffer?.length ?? 0), 0);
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

function hasField(frame, name) {
  const wanted = name.toLowerCase();
  return frame.fields.some((field) => field.name.toLowerCase() === wanted);
}

function rowsFor(refId, identifyingField) {
  return frames
    .filter((frame) => frame.refId === refId || (!frame.refId && hasField(frame, identifyingField)))
    .flatMap(rowsFrom);
}

function cell(row, name) {
  const wanted = name.toLowerCase();
  const key = Object.keys(row).find((candidate) => candidate.toLowerCase() === wanted);
  return key ? row[key] : undefined;
}

function text(value, fallback = "") {
  const normalized = String(value ?? "").trim();
  return normalized || fallback;
}

function number(value) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : 0;
}

function bool(value) {
  return ["1", "true", "yes", "up", "ok"].includes(text(value).toLowerCase());
}

function escapeHtml(value) {
  return text(value, "unknown").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#039;",
  })[character]);
}

function normalizeDomain(value) {
  return text(value).toLowerCase().replace(/\.$/, "");
}

function parseSite(row) {
  const configuredSite = text(cell(row, "site"));
  const rawURL = text(cell(row, "url")) || configuredSite;
  let scheme = text(cell(row, "scheme"), "https").toLowerCase();
  let domain = normalizeDomain(cell(row, "domain"));
  let port = text(cell(row, "port"));
  if (rawURL) {
    try {
      const parsed = new URL(rawURL.includes("://") ? rawURL : `${scheme}://${rawURL}`);
      scheme = parsed.protocol.replace(":", "") || scheme;
      domain = domain || normalizeDomain(parsed.hostname);
      port = port || parsed.port;
    } catch {
      // The exported labels remain usable even when a configured probe target
      // is not a strict WHATWG URL.
    }
  }
  port = port || (scheme === "https" ? "443" : "80");
  const canonicalURL = rawURL || `${scheme}://${domain}:${port}`;
  return {
    site: configuredSite || canonicalURL,
    url: canonicalURL,
    scheme,
    domain,
    port,
    path: text(cell(row, "path")),
    resolvedIP: text(cell(row, "resolved_ip")),
    resolver: text(cell(row, "resolver")),
    resolverAddress: text(cell(row, "resolver_address")),
  };
}

function hostIdentity(row) {
  return text(cell(row, "host_id")) ||
    text(cell(row, "observer")) ||
    text(cell(row, "host"));
}

function hostDisplay(row, identity) {
  return text(cell(row, "host_name")) || identity;
}

function observationKey(row) {
  const parsed = parseSite(row);
  return [
    hostIdentity(row).toLowerCase(),
    text(cell(row, "vantage")).toLowerCase(),
    parsed.site.toLowerCase(),
    parsed.url.toLowerCase(),
    parsed.domain,
    parsed.scheme,
    parsed.port,
    parsed.path,
    parsed.resolvedIP,
    parsed.resolver,
    parsed.resolverAddress,
  ].join("\u001f");
}

const observations = new Map();

function ensureObservation(row) {
  const parsed = parseSite(row);
  if (!parsed.site || !parsed.domain || !parsed.url) {
    return null;
  }
  const key = observationKey(row);
  let observation = observations.get(key);
  if (!observation) {
    const identity = hostIdentity(row);
    observation = {
      key,
      observer: identity,
      hostName: hostDisplay(row, identity),
      vantage: text(cell(row, "vantage"), "unknown"),
      ...parsed,
      title: "",
      server: "",
      contentType: "",
      technologies: "",
      targetSource: "",
      tlsSubject: "",
      tlsIssuer: "",
      errorClass: "",
      reachable: null,
      success: null,
      statusCode: 0,
      durationMS: 0,
      contentChanged: null,
      contentChanges: 0,
      contentChangedAt: 0,
      tlsValid: null,
      tlsNotAfter: 0,
    };
    observations.set(key, observation);
  }
  return observation;
}

for (const row of rowsFor("A", "site")) {
  const observation = ensureObservation(row);
  if (!observation) {
    continue;
  }
  observation.title = text(cell(row, "title"));
  observation.server = text(cell(row, "server"));
  observation.contentType = text(cell(row, "content_type"));
  observation.technologies = text(cell(row, "technologies"));
  observation.targetSource = text(cell(row, "target_source"));
  observation.tlsSubject = text(cell(row, "tls_subject"));
  observation.tlsIssuer = text(cell(row, "tls_issuer"));
  observation.errorClass = text(cell(row, "error_class"));
}

for (const row of rowsFor("B", "site")) {
  const observation = ensureObservation(row);
  if (observation) {
    observation.success = bool(row.__value);
    observation.errorClass = observation.errorClass || text(cell(row, "error_class"));
  }
}

for (const row of rowsFor("C", "site")) {
  const observation = ensureObservation(row);
  if (observation) {
    observation.statusCode = number(row.__value);
  }
}

for (const row of rowsFor("D", "site")) {
  const observation = ensureObservation(row);
  if (observation) {
    observation.durationMS = number(row.__value);
  }
}

for (const row of rowsFor("E", "site")) {
  const observation = ensureObservation(row);
  if (observation) {
    observation.tlsValid = bool(row.__value);
  }
}

for (const row of rowsFor("F", "site")) {
  const observation = ensureObservation(row);
  if (observation) {
    observation.tlsNotAfter = number(row.__value);
  }
}

for (const row of rowsFor("K", "site")) {
  const observation = ensureObservation(row);
  if (observation) {
    observation.contentChanged = bool(row.__value);
  }
}

for (const row of rowsFor("L", "site")) {
  const observation = ensureObservation(row);
  if (observation) {
    observation.contentChanges = number(row.__value);
  }
}

for (const row of rowsFor("M", "site")) {
  const observation = ensureObservation(row);
  if (observation) {
    observation.contentChangedAt = number(row.__value);
  }
}

for (const row of rowsFor("N", "site")) {
  const observation = ensureObservation(row);
  if (observation) {
    observation.reachable = bool(row.__value);
  }
}

const dnsAnswers = rowsFor("G", "resolved_ip")
  .map((row) => ({
    observer: hostIdentity(row),
    hostName: hostDisplay(row, hostIdentity(row)),
    vantage: text(cell(row, "vantage"), "unknown"),
    domain: normalizeDomain(cell(row, "domain")),
    resolver: text(cell(row, "resolver"), "system"),
    resolverAddress: text(cell(row, "resolver_address")),
    answer: text(cell(row, "answer")),
    recordType: text(cell(row, "record_type")),
    resolvedIP: text(cell(row, "resolved_ip")),
    cname: normalizeDomain(cell(row, "cname")),
    errorClass: text(cell(row, "error_class")),
  }))
  .filter((answer) =>
    answer.domain && (answer.resolvedIP || answer.cname || answer.errorClass)
  );

const vhosts = rowsFor("H", "backend")
  .map((row) => {
    const identity = hostIdentity(row);
    return {
      host: identity,
      hostName: hostDisplay(row, identity),
      domain: normalizeDomain(cell(row, "domain")),
      backend: text(cell(row, "backend")),
      documentRoot: text(cell(row, "document_root")),
      listen: text(cell(row, "listen")),
      server: text(cell(row, "server")),
      tls: text(cell(row, "tls")),
      source: text(cell(row, "source"), "local configuration"),
    };
  })
  .filter((vhost) => vhost.host && vhost.domain);

const tcpProbes = rowsFor("I", "target_address")
  .map((row) => {
    const identity = hostIdentity(row);
    return {
      observer: identity,
      hostName: hostDisplay(row, identity),
      vantage: text(cell(row, "vantage"), "unknown"),
      targetName: text(cell(row, "target_name")),
      targetAddress: text(cell(row, "target_address")),
      targetPort: text(cell(row, "target_port")),
      errorClass: text(cell(row, "error_class")),
      success: bool(row.__value),
    };
  })
  .filter((probe) => probe.targetAddress && probe.targetPort);

const applicationServices = rowsFor("J", "service")
  .map((row) => {
    const identity = hostIdentity(row);
    return {
      host: identity,
      hostName: hostDisplay(row, identity),
      service: text(cell(row, "service")) ||
        text(cell(row, "service_name")) ||
        text(cell(row, "name"), "application"),
      technology: text(cell(row, "technology")) ||
        text(cell(row, "technologies")),
      address: text(cell(row, "address")) ||
        text(cell(row, "bind_ip")),
      port: text(cell(row, "port")),
      protocol: text(cell(row, "protocol"), "tcp"),
      source: text(cell(row, "source")),
      process: text(cell(row, "process")),
      unit: text(cell(row, "unit")),
      vhost: normalizeDomain(cell(row, "vhost")),
    };
  })
  .filter((service) => service.host);

const nodesByID = new Map();
const edgesByID = new Map();

function ensureNode(id, fields) {
  let node = nodesByID.get(id);
  if (!node) {
    node = {
      id,
      name: fields.displayName,
      symbolSize: fields.symbolSize ?? 34,
      ...fields,
      itemStyle: {
        color: fields.color,
        borderColor: isDark ? "#11161C" : "#FFFFFF",
        borderWidth: 2,
      },
    };
    nodesByID.set(id, node);
  }
  return node;
}

function ensureHostNode(identity, displayName) {
  const stableIdentity = text(identity);
  if (!stableIdentity) {
    return null;
  }
  return ensureNode(`host:${stableIdentity.toLowerCase()}`, {
    displayName: text(displayName, stableIdentity),
    stableIdentity,
    nodeType: "host",
    tier: 0,
    category: 0,
    color: COLORS.host,
    symbol: "roundRect",
    symbolSize: 42,
  });
}

function ensureDomainNode(domain, cname = false) {
  const normalized = normalizeDomain(domain);
  if (!normalized) {
    return null;
  }
  return ensureNode(`domain:${normalized}`, {
    displayName: normalized,
    domain: normalized,
    cname,
    nodeType: cname ? "cname" : "domain",
    tier: 2,
    category: 4,
    color: COLORS.domain,
    symbol: "diamond",
    symbolSize: 38,
  });
}

function ensureIPNode(ip) {
  if (!ip) {
    return null;
  }
  return ensureNode(`ip:${ip.toLowerCase()}`, {
    displayName: ip,
    ip,
    nodeType: "ip",
    tier: 3,
    category: 5,
    color: COLORS.ip,
    symbol: "circle",
    symbolSize: 32,
  });
}

function addEdge(source, target, kind, detail, style = {}) {
  if (!source || !target || source.id === target.id) {
    return;
  }
  const id = `${kind}:${source.id}:${target.id}`;
  let edge = edgesByID.get(id);
  if (!edge) {
    edge = {
      id,
      source: source.id,
      target: target.id,
      kind,
      details: [],
      lineStyle: {
        color: style.color ?? mutedColor,
        width: style.width ?? 1.4,
        opacity: style.opacity ?? 0.72,
        type: style.type ?? "solid",
        curveness: style.curveness ?? 0.04,
      },
    };
    edgesByID.set(id, edge);
  }
  const serialized = JSON.stringify(detail);
  if (!edge.details.some((candidate) => JSON.stringify(candidate) === serialized)) {
    edge.details.push(detail);
  }
}

const observationsBySite = new Map();
for (const observation of [...observations.values()].sort((left, right) =>
  left.site.localeCompare(right.site) ||
  left.url.localeCompare(right.url) ||
  left.vantage.localeCompare(right.vantage) ||
  left.observer.localeCompare(right.observer) ||
  left.resolver.localeCompare(right.resolver) ||
  left.resolverAddress.localeCompare(right.resolverAddress) ||
  left.resolvedIP.localeCompare(right.resolvedIP)
)) {
  const key = `${observation.site}\u001f${observation.url}`.toLowerCase();
  const list = observationsBySite.get(key) ?? [];
  list.push(observation);
  observationsBySite.set(key, list);
}

for (const [siteKey, siteObservations] of observationsBySite) {
  const first = siteObservations[0];
  const hasFailure = siteObservations.some((item) =>
    item.success === false || item.statusCode >= 500 || item.tlsValid === false
  );
  const hasDegraded = siteObservations.some((item) =>
    item.success === null || (item.statusCode >= 400 && item.statusCode < 500)
  );
  const allHealthy = siteObservations.every((item) =>
    item.success === true &&
    (!item.statusCode || item.statusCode < 500) &&
    (item.scheme !== "https" || item.tlsValid !== false)
  );
  const health = hasFailure ? "failed" : hasDegraded ? "degraded" : allHealthy ? "healthy" : "degraded";
  const category = health === "healthy" ? 1 : health === "failed" ? 3 : 2;
  const siteNode = ensureNode(`site:${siteKey}`, {
    displayName: first.site === first.url ? first.site : `${first.site} - ${first.url}`,
    site: first.site,
    url: first.url,
    domain: first.domain,
    scheme: first.scheme,
    port: first.port,
    observations: siteObservations,
    health,
    nodeType: "site",
    tier: 1,
    category,
    color: COLORS[health],
    symbol: "roundRect",
    symbolSize: 46,
  });
  const domainNode = ensureDomainNode(first.domain);
  addEdge(siteNode, domainNode, "site-domain", {
    domain: first.domain,
    scheme: first.scheme,
    port: first.port,
  }, { color: COLORS.domain });
  for (const resolvedIP of [...new Set(
    siteObservations.map((item) => item.resolvedIP).filter(Boolean)
  )]) {
    addEdge(siteNode, ensureIPNode(resolvedIP), "site-address", {
      domain: first.domain,
      resolvedIP,
      resolvers: [...new Set(siteObservations
        .filter((item) => item.resolvedIP === resolvedIP)
        .map((item) => item.resolver)
        .filter(Boolean))].sort().join(", "),
      note: "Exact address used for a site probe",
    }, { color: COLORS.ip, type: "dashed" });
  }
  for (const observation of siteObservations) {
    const hostNode = ensureHostNode(observation.observer, observation.hostName);
    addEdge(hostNode, siteNode, "site-probe", {
      vantage: observation.vantage,
      success: observation.success,
      statusCode: observation.statusCode,
      durationMS: observation.durationMS,
      errorClass: observation.errorClass,
    }, {
      color: observation.success === false ? COLORS.failed : COLORS.healthy,
      type: observation.success === false ? "dashed" : "solid",
    });
  }
}

const dnsAnswersByDomain = new Map();
for (const answer of [...dnsAnswers].sort((left, right) =>
  left.domain.localeCompare(right.domain) ||
  left.resolver.localeCompare(right.resolver) ||
  left.vantage.localeCompare(right.vantage) ||
  left.resolvedIP.localeCompare(right.resolvedIP)
)) {
  const originalDomainNode = ensureDomainNode(answer.domain);
  let answerParent = originalDomainNode;
  if (answer.cname && answer.cname !== answer.domain) {
    const cnameNode = ensureDomainNode(answer.cname, true);
    addEdge(originalDomainNode, cnameNode, "dns-cname", {
      resolver: answer.resolver,
      vantage: answer.vantage,
      observer: answer.observer,
    }, { color: COLORS.domain, type: "dashed" });
    answerParent = cnameNode;
  }
  if (answer.resolvedIP) {
    const ipNode = ensureIPNode(answer.resolvedIP);
    addEdge(answerParent, ipNode, "dns-answer", {
      domain: answer.domain,
      resolver: answer.resolver,
      resolverAddress: answer.resolverAddress,
      vantage: answer.vantage,
      observer: answer.observer,
      recordType: answer.recordType,
      cname: answer.cname,
    }, { color: COLORS.ip });
  } else if (answer.errorClass) {
    const errorID = [
      answer.domain,
      answer.resolver,
      answer.vantage,
      answer.observer,
      answer.errorClass,
    ].join("\u001f").toLowerCase();
    const errorNode = ensureNode(`dns-error:${errorID}`, {
      displayName: `${answer.resolver}: ${answer.errorClass}`,
      nodeType: "dns-error",
      tier: 3,
      category: 3,
      color: COLORS.failed,
      symbol: "roundRect",
      symbolSize: 32,
      ...answer,
    });
    addEdge(originalDomainNode, errorNode, "dns-error", answer, {
      color: COLORS.failed,
      type: "dashed",
    });
  }
  const list = dnsAnswersByDomain.get(answer.domain) ?? [];
  list.push(answer);
  dnsAnswersByDomain.set(answer.domain, list);
}

for (const vhost of [...vhosts].sort((left, right) =>
  left.domain.localeCompare(right.domain) ||
  left.host.localeCompare(right.host) ||
  left.backend.localeCompare(right.backend)
)) {
  const hostNode = ensureHostNode(vhost.host, vhost.hostName);
  const vhostID = [
    vhost.host,
    vhost.domain,
    vhost.backend,
    vhost.documentRoot,
    vhost.listen,
    vhost.server,
    vhost.tls,
    vhost.source,
  ].join("\u001f").toLowerCase();
  const vhostNode = ensureNode(`vhost:${vhostID}`, {
    displayName: `${vhost.domain} @ ${vhost.hostName || vhost.host}`,
    nodeType: "vhost",
    tier: 4,
    category: 6,
    color: COLORS.vhost,
    symbol: "rect",
    symbolSize: 38,
    ...vhost,
  });
  const domainNode = ensureDomainNode(vhost.domain);
  const answers = dnsAnswersByDomain.get(vhost.domain) ?? [];
  if (answers.length) {
    for (const answer of answers) {
      if (!answer.resolvedIP) {
        continue;
      }
      addEdge(ensureIPNode(answer.resolvedIP), vhostNode, "dns-vhost-correlation", {
        domain: vhost.domain,
        resolver: answer.resolver,
        vantage: answer.vantage,
        note: "Correlation by domain; not an ownership assertion",
      }, { color: COLORS.vhost, type: "dashed", opacity: 0.55 });
    }
  } else {
    addEdge(domainNode, vhostNode, "domain-vhost", {
      domain: vhost.domain,
      note: "Vhost discovered without a DNS answer in the selected data",
    }, { color: COLORS.vhost, type: "dashed" });
  }
  addEdge(vhostNode, hostNode, "vhost-host", {
    source: vhost.source,
    documentRoot: vhost.documentRoot,
  }, { color: COLORS.host });
  if (vhost.backend) {
    const backendNode = ensureNode(`backend:${vhost.backend.toLowerCase()}`, {
      displayName: vhost.backend,
      backend: vhost.backend,
      nodeType: "backend",
      tier: 5,
      category: 7,
      color: COLORS.backend,
      symbol: "roundRect",
      symbolSize: 34,
    });
    addEdge(vhostNode, backendNode, "vhost-backend", {
      domain: vhost.domain,
      host: vhost.host,
      source: vhost.source,
    }, { color: COLORS.backend });
  }
}

for (const probe of [...tcpProbes].sort((left, right) =>
  left.observer.localeCompare(right.observer) ||
  left.targetAddress.localeCompare(right.targetAddress) ||
  Number(left.targetPort) - Number(right.targetPort)
)) {
  const hostNode = ensureHostNode(probe.observer, probe.hostName);
  const endpointID = `tcp:${probe.targetAddress.toLowerCase()}:${probe.targetPort}`;
  const endpointNode = ensureNode(endpointID, {
    displayName: `${probe.targetName || probe.targetAddress}:${probe.targetPort}`,
    nodeType: "tcp",
    tier: 5,
    category: probe.success ? 1 : 3,
    color: probe.success ? COLORS.healthy : COLORS.failed,
    symbol: "pin",
    symbolSize: 38,
    ...probe,
  });
  addEdge(hostNode, endpointNode, "tcp-probe", probe, {
    color: probe.success ? COLORS.healthy : COLORS.failed,
    type: probe.success ? "solid" : "dashed",
  });
}

for (const service of [...applicationServices].sort((left, right) =>
  left.host.localeCompare(right.host) ||
  left.service.localeCompare(right.service) ||
  Number(left.port) - Number(right.port)
)) {
  const hostNode = ensureHostNode(service.host, service.hostName);
  const serviceKey = [
    service.host,
    service.service,
    service.address,
    service.port,
    service.protocol,
    service.vhost,
  ].join("\u001f").toLowerCase();
  const serviceNode = ensureNode(`service:${serviceKey}`, {
    displayName: `${service.service}${service.port ? ` :${service.port}` : ""}`,
    nodeType: "service",
    tier: 5,
    category: 8,
    color: COLORS.service,
    symbol: "roundRect",
    symbolSize: 34,
    ...service,
  });
  addEdge(hostNode, serviceNode, "application-service", service, {
    color: COLORS.service,
  });
}

const nodes = [...nodesByID.values()].sort((left, right) =>
  left.tier - right.tier ||
  left.id.localeCompare(right.id)
);
const nodesByTier = new Map();
for (const node of nodes) {
  const tierNodes = nodesByTier.get(node.tier) ?? [];
  tierNodes.push(node);
  nodesByTier.set(node.tier, tierNodes);
}
for (const [tier, tierNodes] of nodesByTier) {
  const columns = Math.max(1, Math.ceil(tierNodes.length / 12));
  const rows = Math.ceil(tierNodes.length / columns);
  tierNodes.forEach((node, index) => {
    const column = Math.floor(index / rows);
    const row = index % rows;
    node.x = 100 + tier * 235 + column * 105;
    node.y = 70 + row * 74 + column * 24;
  });
}

const links = [...edgesByID.values()].sort((left, right) =>
  left.source.localeCompare(right.source) ||
  left.target.localeCompare(right.target) ||
  left.kind.localeCompare(right.kind)
);

function formatTimestamp(value) {
  if (!value) {
    return "";
  }
  const date = new Date(value * 1000);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString().replace("T", " ").replace(".000Z", " UTC");
}

function nodeTooltip(node) {
  if (node.nodeType === "host") {
    return [
      `<strong>${escapeHtml(node.displayName)}</strong>`,
      `Stable host: ${escapeHtml(node.stableIdentity)}`,
      "Hostnames are display labels and may repeat.",
    ].join("<br/>");
  }
  if (node.nodeType === "site") {
    const rows = node.observations.slice(0, 20).map((item) => [
      `${escapeHtml(item.vantage)} @ ${escapeHtml(item.observer)}`,
      item.resolver ? `resolver ${escapeHtml(item.resolver)}${item.resolverAddress ? ` (${escapeHtml(item.resolverAddress)})` : ""}` : "",
      item.resolvedIP ? `address ${escapeHtml(item.resolvedIP)}` : "",
      item.reachable === null ? "" : item.reachable ? "HTTP response received" : "no HTTP response",
      item.success === null ? "no result" : item.success ? "success" : "failed",
      item.statusCode ? `HTTP ${escapeHtml(item.statusCode)}` : "",
      item.durationMS ? `${escapeHtml(Math.round(item.durationMS))} ms` : "",
      item.errorClass ? escapeHtml(item.errorClass) : "",
    ].filter(Boolean).join(" | "));
    const representative = node.observations.find((item) =>
      item.title || item.server || item.technologies || item.tlsSubject
    ) ?? node.observations[0];
    return [
      `<strong>${escapeHtml(node.site)}</strong>`,
      `URL: ${escapeHtml(node.url)}`,
      `Health: ${escapeHtml(node.health)}`,
      representative.title ? `Title: ${escapeHtml(representative.title)}` : "",
      representative.server ? `Server: ${escapeHtml(representative.server)}` : "",
      representative.contentType ? `Content-Type: ${escapeHtml(representative.contentType)}` : "",
      representative.technologies ? `Technologies: ${escapeHtml(representative.technologies)}` : "",
      representative.targetSource ? `Target source: ${escapeHtml(representative.targetSource)}` : "",
      representative.contentChanges ? `Observed content changes: ${escapeHtml(representative.contentChanges)}` : "",
      representative.contentChangedAt ? `Last content change: ${escapeHtml(formatTimestamp(representative.contentChangedAt))}` : "",
      representative.tlsSubject ? `TLS subject: ${escapeHtml(representative.tlsSubject)}` : "",
      representative.tlsIssuer ? `TLS issuer: ${escapeHtml(representative.tlsIssuer)}` : "",
      representative.tlsNotAfter ? `TLS expires: ${escapeHtml(formatTimestamp(representative.tlsNotAfter))}` : "",
      "<br/><strong>Probe observations</strong>",
      ...rows,
      node.observations.length > rows.length ? `+${node.observations.length - rows.length} more` : "",
    ].filter(Boolean).join("<br/>");
  }
  if (node.nodeType === "domain" || node.nodeType === "cname") {
    return `<strong>${node.cname ? "CNAME" : "Domain"}</strong><br/>${escapeHtml(node.domain)}`;
  }
  if (node.nodeType === "ip") {
    return `<strong>DNS answer</strong><br/>${escapeHtml(node.ip)}`;
  }
  if (node.nodeType === "dns-error") {
    return [
      `<strong>DNS failure: ${escapeHtml(node.domain)}</strong>`,
      `Resolver: ${escapeHtml(node.resolver)}${node.resolverAddress ? ` (${escapeHtml(node.resolverAddress)})` : ""}`,
      `Vantage: ${escapeHtml(node.vantage)}`,
      `Error: ${escapeHtml(node.errorClass)}`,
    ].join("<br/>");
  }
  if (node.nodeType === "vhost") {
    return [
      `<strong>Vhost: ${escapeHtml(node.domain)}</strong>`,
      `Stable host: ${escapeHtml(node.host)}`,
      node.hostName ? `Host name: ${escapeHtml(node.hostName)}` : "",
      node.backend ? `Backend: ${escapeHtml(node.backend)}` : "",
      node.documentRoot ? `Document root: ${escapeHtml(node.documentRoot)}` : "",
      node.listen ? `Listen: ${escapeHtml(node.listen)}` : "",
      node.server ? `Server: ${escapeHtml(node.server)}` : "",
      node.tls ? `TLS: ${escapeHtml(node.tls)}` : "",
      `Source: ${escapeHtml(node.source)}`,
    ].filter(Boolean).join("<br/>");
  }
  if (node.nodeType === "tcp") {
    return [
      `<strong>TCP ${escapeHtml(node.targetAddress)}:${escapeHtml(node.targetPort)}</strong>`,
      `From: ${escapeHtml(node.observer)} / ${escapeHtml(node.vantage)}`,
      `Result: ${node.success ? "reachable" : "failed"}`,
      node.errorClass ? `Error: ${escapeHtml(node.errorClass)}` : "",
    ].filter(Boolean).join("<br/>");
  }
  if (node.nodeType === "service") {
    return [
      `<strong>${escapeHtml(node.service)}</strong>`,
      `Stable host: ${escapeHtml(node.host)}`,
      node.technology ? `Technology: ${escapeHtml(node.technology)}` : "",
      node.address || node.port
        ? `Listener: ${escapeHtml(node.protocol)} ${escapeHtml(node.address || "*")}:${escapeHtml(node.port || "?")}`
        : "",
      node.source ? `Source: ${escapeHtml(node.source)}` : "",
      node.process ? `Process: ${escapeHtml(node.process)}` : "",
      node.unit ? `Unit: ${escapeHtml(node.unit)}` : "",
      node.vhost ? `Vhost: ${escapeHtml(node.vhost)}` : "",
    ].filter(Boolean).join("<br/>");
  }
  return `<strong>${escapeHtml(node.displayName)}</strong>`;
}

function edgeTooltip(edge) {
  const source = nodesByID.get(edge.source);
  const target = nodesByID.get(edge.target);
  const details = edge.details.slice(0, 20).map((detail) =>
    Object.entries(detail)
      .filter(([, value]) => value !== "" && value !== null && value !== undefined)
      .map(([key, value]) => `${escapeHtml(key)}=${escapeHtml(value)}`)
      .join(" | ")
  );
  return [
    `<strong>${escapeHtml(source?.displayName || edge.source)} &rarr; ${escapeHtml(target?.displayName || edge.target)}</strong>`,
    `Relation: ${escapeHtml(edge.kind)}`,
    ...details,
    edge.details.length > details.length ? `+${edge.details.length - details.length} more` : "",
  ].filter(Boolean).join("<br/>");
}

return {
  animation: false,
  legend: {
    top: 4,
    left: 8,
    textStyle: { color: textColor },
    data: [
      "Host / observer",
      "Healthy / reachable",
      "Degraded / unknown",
      "Failed",
      "Domain / CNAME",
      "DNS answer",
      "Vhost",
      "Backend",
      "Application service",
    ],
  },
  graphic: [{
    type: "text",
    right: 16,
    top: 8,
    silent: true,
    style: {
      text: `${observationsBySite.size} sites  |  ${dnsAnswers.length} DNS answers  |  ${vhosts.length} vhosts`,
      fill: mutedColor,
      fontSize: 11,
    },
  }],
  tooltip: {
    trigger: "item",
    confine: true,
    renderMode: "html",
    enterable: true,
    extraCssText: "max-width:min(620px,48vw);max-height:52vh;overflow:hidden auto;white-space:normal;line-height:1.4;",
    backgroundColor: panelColor,
    borderColor: isDark ? "#48515B" : "#D0D7DE",
    textStyle: { color: textColor, fontSize: 12 },
    formatter: (params) =>
      params.dataType === "edge"
        ? edgeTooltip(params.data)
        : nodeTooltip(params.data),
  },
  series: [{
    id: "dnsnetscapeatlas-site-map",
    type: "graph",
    layout: "none",
    left: 50,
    right: 50,
    top: 86,
    bottom: 40,
    roam: true,
    draggable: false,
    scaleLimit: { min: 0.4, max: 8 },
    data: nodes,
    links,
    categories: [
      { name: "Host / observer", itemStyle: { color: COLORS.host } },
      { name: "Healthy / reachable", itemStyle: { color: COLORS.healthy } },
      { name: "Degraded / unknown", itemStyle: { color: COLORS.degraded } },
      { name: "Failed", itemStyle: { color: COLORS.failed } },
      { name: "Domain / CNAME", itemStyle: { color: COLORS.domain } },
      { name: "DNS answer", itemStyle: { color: COLORS.ip } },
      { name: "Vhost", itemStyle: { color: COLORS.vhost } },
      { name: "Backend", itemStyle: { color: COLORS.backend } },
      { name: "Application service", itemStyle: { color: COLORS.service } },
    ],
    edgeSymbol: ["none", "arrow"],
    edgeSymbolSize: [0, 8],
    lineStyle: { opacity: 0.72, width: 1.4 },
    label: {
      show: true,
      position: "bottom",
      distance: 6,
      color: textColor,
      fontSize: 10,
      formatter: (params) => params.data.displayName,
    },
    emphasis: {
      focus: "adjacency",
      lineStyle: { opacity: 1, width: 2.4 },
      label: { show: true },
    },
    blur: {
      itemStyle: { opacity: 0.14 },
      lineStyle: { opacity: 0.04 },
      label: { opacity: 0.14 },
    },
  }],
};
