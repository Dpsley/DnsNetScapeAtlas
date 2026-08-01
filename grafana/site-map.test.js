const fs = require("fs");

const dashboard = JSON.parse(
  fs.readFileSync("grafana/dnsnetscapeatlas-sites-dashboard.json", "utf8")
);
const panel = dashboard.panels.find((candidate) => candidate.id === 5);
const normalizeNewlines = (value) => value.replace(/\r\n?/g, "\n");
const source = normalizeNewlines(
  fs.readFileSync("grafana/site-map.js", "utf8")
).trimEnd();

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

const observations = [
  {
    observer: "gateway-a",
    host: "gateway-a",
    host_name: "shared-gateway",
    vantage: "corporate",
    site: "example-app",
    url: "https://app.example.test/status",
    domain: "app.example.test",
    scheme: "https",
    port: "443",
    path: "/status",
    resolved_ip: "10.100.2.3",
    resolver: "corporate-dns",
    resolver_address: "192.168.100.23",
    title: "Example App",
    server: "nginx",
    content_type: "text/html",
    technologies: "nginx,Laravel",
    content_sha256: "aaaaaaaa",
    tls_subject: "CN=app.example.test",
    tls_issuer: "Example CA",
    error_class: "",
    Value: 1,
  },
  {
    observer: "gateway-b",
    host: "gateway-b",
    host_name: "shared-gateway",
    vantage: "internet",
    site: "example-app",
    url: "https://app.example.test/status",
    domain: "app.example.test",
    scheme: "https",
    port: "443",
    path: "/status",
    resolved_ip: "203.0.113.10",
    resolver: "google",
    resolver_address: "8.8.8.8",
    title: "WAF rejection",
    server: "openresty",
    content_type: "text/html",
    technologies: "openresty",
    content_sha256: "bbbbbbbb",
    tls_subject: "CN=app.example.test",
    tls_issuer: "Example CA",
    error_class: "http_403",
    Value: 1,
  },
  {
    observer: "gateway-b",
    host: "gateway-b",
    host_name: "shared-gateway",
    vantage: "internet",
    site: "example-app",
    url: "https://app.example.test/status",
    domain: "app.example.test",
    scheme: "https",
    port: "443",
    path: "/status",
    resolved_ip: "203.0.113.11",
    resolver: "cloudflare",
    resolver_address: "1.1.1.1",
    title: "Example App",
    server: "nginx",
    content_type: "text/html",
    technologies: "nginx,Laravel",
    content_sha256: "cccccccc",
    tls_subject: "CN=app.example.test",
    tls_issuer: "Example CA",
    error_class: "",
    Value: 1,
  },
];

const success = [
  { ...observations[0], Value: 1 },
  { ...observations[1], Value: 0 },
  { ...observations[2], Value: 1 },
];
const status = [
  { ...observations[0], Value: 200 },
  { ...observations[1], Value: 403 },
  { ...observations[2], Value: 200 },
];
const duration = [
  { ...observations[0], Value: 84 },
  { ...observations[1], Value: 241 },
  { ...observations[2], Value: 112 },
];
const tlsValid = observations.map((row) => ({ ...row, Value: 1 }));
const tlsNotAfter = observations.map((row) => ({
  ...row,
  Value: 1893456000,
}));

const dnsAnswers = [
  {
    observer: "gateway-a",
    host: "gateway-a",
    host_name: "shared-gateway",
    vantage: "corporate",
    domain: "app.example.test",
    resolver: "192.168.100.23",
    resolved_ip: "10.100.2.3",
    cname: "",
    Value: 1,
  },
  {
    observer: "gateway-b",
    host: "gateway-b",
    host_name: "shared-gateway",
    vantage: "internet",
    domain: "app.example.test",
    resolver: "8.8.8.8",
    resolved_ip: "203.0.113.10",
    cname: "edge.example.net",
    Value: 1,
  },
  {
    observer: "gateway-b",
    host: "gateway-b",
    host_name: "shared-gateway",
    vantage: "internet",
    domain: "app.example.test",
    resolver: "1.1.1.1",
    resolved_ip: "203.0.113.11",
    cname: "edge.example.net",
    Value: 1,
  },
  {
    observer: "gateway-a",
    host: "gateway-a",
    host_name: "shared-gateway",
    vantage: "isolated-segment",
    domain: "app.example.test",
    resolver: "isolated-dns",
    resolver_address: "10.200.0.53",
    resolved_ip: "",
    cname: "",
    answer: "",
    record_type: "",
    error_class: "dns_not_found",
    Value: 0,
  },
];

const vhosts = [
  {
    host: "web-a",
    host_name: "shared-web",
    domain: "app.example.test",
    backend: "http://127.0.0.1:8080",
    document_root: "/srv/app-a/public",
    source: "nginx",
    Value: 1,
  },
  {
    host: "web-b",
    host_name: "shared-web",
    domain: "app.example.test",
    backend: "http://10.100.2.44:9000",
    document_root: "/srv/app-b/public",
    source: "apache",
    Value: 1,
  },
];

const tcpProbes = [
  {
    observer: "gateway-a",
    host: "gateway-a",
    host_name: "shared-gateway",
    vantage: "corporate",
    target_name: "web-a",
    target_address: "10.100.2.3",
    target_port: "443",
    error_class: "",
    Value: 1,
  },
  {
    observer: "gateway-b",
    host: "gateway-b",
    host_name: "shared-gateway",
    vantage: "internet",
    target_name: "web-a",
    target_address: "10.100.2.3",
    target_port: "443",
    error_class: "timeout",
    Value: 0,
  },
];

const services = [
  {
    host: "web-a",
    host_name: "shared-web",
    service: "Laravel API",
    process: "php-fpm",
    unit: "php8.3-fpm.service",
    vhost: "app.example.test",
    technology: "PHP 8.3 / Laravel",
    address: "127.0.0.1",
    port: "8080",
    protocol: "tcp",
    source: "process/listener correlation",
    Value: 1,
  },
  {
    host: "web-b",
    host_name: "shared-web",
    service: "Application backend",
    process: "uvicorn",
    unit: "app.service",
    vhost: "app.example.test",
    technology: "Python / FastAPI",
    address: "10.100.2.44",
    port: "9000",
    protocol: "tcp",
    source: "systemd and listener",
    Value: 1,
  },
];

const context = {
  panel: {
    data: {
      series: [
        frame("A", observations),
        frame("B", success),
        frame("C", status),
        frame("D", duration),
        frame("E", tlsValid),
        frame("F", tlsNotAfter),
        frame("G", dnsAnswers),
        frame("H", vhosts),
        frame("I", tcpProbes),
        frame("J", services),
      ],
    },
  },
  grafana: { theme: { isDark: true } },
};

assert(panel, "site topology panel is missing");
assert(
  panel.type === "volkovlabs-echarts-panel",
  "site topology must use Business Charts"
);
assert(
  normalizeNewlines(panel.options.getOption).trimEnd() === source,
  "embedded site topology differs from site-map.js"
);

const option = new Function("context", panel.options.getOption)(context);
const graph = option.series[0];

for (const id of ["host:gateway-a", "host:gateway-b", "host:web-a", "host:web-b"]) {
  assert(graph.data.some((node) => node.id === id), `stable host node ${id} is missing`);
}
assert(
  graph.data.filter((node) => node.displayName === "shared-gateway").length === 2 &&
    graph.data.filter((node) => node.displayName === "shared-web").length === 2,
  "duplicate display hostnames collapsed stable hosts"
);

const siteNodes = graph.data.filter((node) => node.nodeType === "site");
assert(
  siteNodes.length === 1 &&
    siteNodes[0].observations.length === 3 &&
    siteNodes[0].health === "failed",
  "one site observed from two vantages was not aggregated correctly"
);
assert(
  graph.links.filter((link) => link.kind === "site-address").length === 3,
  "per-address site probes were collapsed or not linked to their exact IP"
);

const answerIPs = ["10.100.2.3", "203.0.113.10", "203.0.113.11"];
assert(
  answerIPs.every((ip) => graph.data.some((node) => node.id === `ip:${ip}`)),
  "split-DNS or multi-IP answers were discarded"
);
assert(
  graph.links.filter((link) => link.kind === "dns-answer").length === 3,
  "DNS answer edges do not preserve resolver-specific multi-IP evidence"
);
assert(
  graph.data.some((node) => node.id === "domain:edge.example.net" && node.cname),
  "CNAME node is missing"
);
assert(
  graph.data.some((node) =>
    node.nodeType === "dns-error" && node.errorClass === "dns_not_found"
  ),
  "resolver-specific DNS failures are missing from the topology"
);

const vhostNodes = graph.data.filter((node) => node.nodeType === "vhost");
const correlations = graph.links.filter((link) =>
  link.kind === "dns-vhost-correlation"
);
assert(vhostNodes.length === 2, "multiple vhost placements for one domain were collapsed");
assert(
  correlations.length === answerIPs.length * vhostNodes.length,
  `expected many-to-many DNS↔vhost evidence, got ${correlations.length} correlations`
);
assert(
  correlations.every((link) =>
    link.details.every((detail) =>
      detail.note === "Correlation by domain; not an ownership assertion"
    )
  ),
  "DNS-to-vhost correlation is presented as ownership"
);

assert(
  graph.links.some((link) =>
    link.kind === "tcp-probe" &&
    link.source === "host:gateway-a" &&
    link.target === "tcp:10.100.2.3:443"
  ) &&
    graph.links.some((link) =>
      link.kind === "tcp-probe" &&
      link.source === "host:gateway-b" &&
      link.target === "tcp:10.100.2.3:443"
    ),
  "TCP reachability observations from duplicate-named vantages were merged"
);
assert(
  graph.data.filter((node) => node.nodeType === "service").length === 2,
  "application services are missing from the topology"
);

const siteTooltip = option.tooltip.formatter({
  dataType: "node",
  data: siteNodes[0],
});
assert(
  siteTooltip.includes("Example App") &&
    siteTooltip.includes("Laravel") &&
    siteTooltip.includes("corporate") &&
    siteTooltip.includes("internet") &&
    siteTooltip.includes("192.168.100.23") &&
    siteTooltip.includes("203.0.113.11") &&
    siteTooltip.includes("https://app.example.test/status") &&
    siteTooltip.includes("TLS expires"),
  "site tooltip lost scrape, technology, vantage, or TLS evidence"
);

const correlationTooltip = option.tooltip.formatter({
  dataType: "edge",
  data: correlations[0],
});
assert(
  correlationTooltip.includes("not an ownership assertion"),
  "correlation tooltip overstates site ownership"
);

const repeated = new Function("context", panel.options.getOption)(context).series[0];
assert(
  JSON.stringify(graph.data.map(({ id, x, y }) => ({ id, x, y }))) ===
    JSON.stringify(repeated.data.map(({ id, x, y }) => ({ id, x, y }))) &&
    JSON.stringify(graph.links.map(({ id, source, target }) => ({ id, source, target }))) ===
    JSON.stringify(repeated.links.map(({ id, source, target }) => ({ id, source, target }))),
  "site topology changes for identical input"
);
const reversedContext = {
  ...context,
  panel: {
    ...context.panel,
    data: {
      series: context.panel.data.series.map((series) => ({
        ...series,
        fields: series.fields.map((field) => ({
          ...field,
          values: [...field.values].reverse(),
        })),
      })),
    },
  },
};
const reversed = new Function("context", panel.options.getOption)(reversedContext).series[0];
assert(
  JSON.stringify(graph.data.map(({ id, x, y }) => ({ id, x, y }))) ===
    JSON.stringify(reversed.data.map(({ id, x, y }) => ({ id, x, y }))) &&
    JSON.stringify(graph.links.map(({ id, source, target }) => ({ id, source, target }))) ===
    JSON.stringify(reversed.links.map(({ id, source, target }) => ({ id, source, target }))),
  "site topology depends on Prometheus row order"
);

const allExpressions = dashboard.panels
  .flatMap((dashboardPanel) => dashboardPanel.targets ?? [])
  .map((target) => target.expr ?? "")
  .join("\n");
for (const metric of [
  "dnsnetscapeatlas_site_probe_info",
  "dnsnetscapeatlas_site_probe_reachable",
  "dnsnetscapeatlas_site_probe_success",
  "dnsnetscapeatlas_site_http_status_code",
  "dnsnetscapeatlas_site_duration_milliseconds",
  "dnsnetscapeatlas_site_tls_valid",
  "dnsnetscapeatlas_site_tls_not_after_timestamp_seconds",
  "dnsnetscapeatlas_site_content_changed",
  "dnsnetscapeatlas_site_content_changes_total",
  "dnsnetscapeatlas_site_content_changed_timestamp_seconds",
  "dnsnetscapeatlas_target_catalog_info",
  "dnsnetscapeatlas_target_catalog_enabled",
  "dnsnetscapeatlas_target_catalog_up",
  "dnsnetscapeatlas_target_catalog_targets",
  "dnsnetscapeatlas_target_catalog_limit_reached",
  "dnsnetscapeatlas_target_catalog_timestamp_seconds",
  "dnsnetscapeatlas_discovery_jobs_scheduled",
  "dnsnetscapeatlas_discovery_job_limit",
  "dnsnetscapeatlas_discovery_job_limit_reached",
  "dnsnetscapeatlas_dns_answer_info",
  "dnsnetscapeatlas_vhost_info",
  "dnsnetscapeatlas_tcp_probe_success",
  "dnsnetscapeatlas_application_service_info",
]) {
  assert(allExpressions.includes(metric), `dashboard does not query ${metric}`);
}
const topologyTargets = new Map(panel.targets.map((target) => [target.refId, target.expr]));
assert(
  ["A", "B", "C", "D", "E", "F"].every((refId) =>
    ["url", "path", "resolved_ip", "resolver", "resolver_address"].every((label) =>
      topologyTargets.get(refId).includes(label)
    )
  ),
  "site queries collapse URL/path, resolver, or per-address probe observations"
);
assert(
  ["B", "C", "D", "E", "F", "K", "L", "M", "N"].every((refId) =>
    !["host_name", "title", "content_sha256", "technologies", "tls_subject", "error_class"].some(
      (label) => topologyTargets.get(refId).includes(label)
    )
  ) &&
    topologyTargets.get("A").includes("target_source") &&
    !["title", "content_sha256"].some((label) =>
      topologyTargets.get("A").includes(label)
    ),
  "site numeric metrics or info metadata retain high-churn labels"
);
assert(
  ["answer", "record_type", "resolver_address", "error_class"].every((label) =>
    topologyTargets.get("G").includes(label)
  ) &&
    ["listen", "server", "tls"].every((label) =>
      topologyTargets.get("H").includes(label)
    ) &&
    ["resolver", "resolver_address", "domain"].every((label) =>
      topologyTargets.get("I").includes(label)
    ) &&
    ["process", "unit", "vhost"].every((label) =>
      topologyTargets.get("J").includes(label)
    ),
  "DNS, vhost, TCP, or application-service query labels disagree with atlas.go"
);
assert(
  ["host", "vantage", "site", "domain", "resolver"].every((name) =>
    dashboard.templating.list.some((variable) => variable.name === name)
  ),
  "site dashboard variables are incomplete"
);
assert(
  dashboard.panels.some((candidate) => candidate.title === "DNS answers (resolver × vantage)") &&
    dashboard.panels.some((candidate) => candidate.title === "Vhosts and backends") &&
    dashboard.panels.some((candidate) => candidate.title === "TCP reachability by vantage") &&
    dashboard.panels.some((candidate) => candidate.title === "Automatic catalog and discovery workload status"),
  "site dashboard is missing evidence tables"
);
assert(
  dashboard.links.some((link) => link.url.includes("dnsnetscapeatlas-network-map")),
  "Sites dashboard has no working link back to the network inventory"
);

console.log(
  `site map: ${graph.data.length} nodes, ${graph.links.length} links, ${correlations.length} DNS↔vhost correlations`
);
