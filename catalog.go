package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const discoveryCatalogMaxResponseBytes int64 = 4 * 1024 * 1024

type discoveryPrometheusCatalogResponse struct {
	Status string `json:"status"`
	Error  string `json:"error"`
	Data   struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Metric map[string]string `json:"metric"`
		} `json:"result"`
	} `json:"data"`
}

func collectDiscoveryCatalogTargets(
	cfg TargetCatalogConfig,
	paths []string,
	now time.Time,
) ([]SiteTargetConfig, TargetCatalogObservation) {
	cfg = normalizeDiscoveryTargetCatalog(cfg)
	observation := TargetCatalogObservation{Enabled: cfg.Enabled}
	if !cfg.Enabled {
		return nil, observation
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	observation.ObservedAt = now
	fail := func(err error) ([]SiteTargetConfig, TargetCatalogObservation) {
		observation.Error = sanitizeDiscoveryError(err.Error())
		return nil, observation
	}
	if len(cfg.AllowedDomains) == 0 {
		return fail(fmt.Errorf("target catalog requires at least one allowed_domains rule"))
	}
	endpoint, requestHost, err := discoveryCatalogQueryURL(cfg)
	if err != nil {
		return fail(err)
	}

	timeout := time.Duration(cfg.TimeoutMilliseconds) * time.Millisecond
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		Proxy:       nil,
		DialContext: discoveryPinnedDialContext(dialer, requestHost, cfg.Address),
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: requestHost,
		},
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return fmt.Errorf("target catalog redirects are disabled")
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return fail(err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "DnsNetScapeAtlas/read-only-catalog")
	if token := strings.TrimSpace(os.Getenv(cfg.BearerTokenEnvironment)); token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}

	response, err := client.Do(request)
	if err != nil {
		return fail(err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fail(fmt.Errorf(
			"target catalog returned HTTP %d: %s",
			response.StatusCode,
			httpErrorSummary(response.Body),
		))
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, discoveryCatalogMaxResponseBytes+1))
	if err != nil {
		return fail(err)
	}
	if int64(len(data)) > discoveryCatalogMaxResponseBytes {
		return fail(fmt.Errorf("target catalog response exceeds configured safety limit"))
	}
	var catalogResponse discoveryPrometheusCatalogResponse
	if err := json.Unmarshal(data, &catalogResponse); err != nil {
		return fail(fmt.Errorf("decode target catalog: %w", err))
	}
	if catalogResponse.Status != "success" || catalogResponse.Data.ResultType != "vector" {
		message := "target catalog query did not return a successful vector"
		if catalogResponse.Error != "" {
			message += ": " + catalogResponse.Error
		}
		return fail(fmt.Errorf("%s", message))
	}
	observation.Up = true

	paths = normalizeDiscoveryPaths(paths)
	if len(paths) == 0 {
		paths = []string{"/"}
	}
	seen := map[string]bool{}
	targets := make([]SiteTargetConfig, 0, len(catalogResponse.Data.Result))
	for _, result := range catalogResponse.Data.Result {
		domain := discoveryHostname(result.Metric["domain"])
		if !isDiscoveryProbeableName(domain) || !discoveryCatalogDomainAllowed(domain, cfg.AllowedDomains) {
			continue
		}
		listen := strings.TrimSpace(result.Metric["listen"])
		portNumber := discoveryListenPort(listen)
		if portNumber < 1 || portNumber > 65535 {
			continue
		}
		tlsEnabled, _ := strconv.ParseBool(strings.TrimSpace(result.Metric["tls"]))
		tlsEnabled = tlsEnabled || discoveryListenTLS(listen)
		scheme := "http"
		if tlsEnabled {
			scheme = "https"
		}
		key := scheme + "\x00" + domain + "\x00" + strconv.Itoa(portNumber)
		if seen[key] {
			continue
		}
		seen[key] = true
		hostPart := domain
		if (scheme == "http" && portNumber != 80) || (scheme == "https" && portNumber != 443) {
			hostPart = net.JoinHostPort(domain, strconv.Itoa(portNumber))
		}
		targets = append(targets, SiteTargetConfig{
			Name:                  "catalog:" + domain + ":" + strconv.Itoa(portNumber),
			Source:                "prometheus_vhost_catalog",
			URL:                   scheme + "://" + hostPart + "/",
			Host:                  domain,
			Resolvers:             append([]string(nil), cfg.Resolvers...),
			Paths:                 append([]string(nil), paths...),
			AllowCIDRs:            append([]string(nil), cfg.AllowCIDRs...),
			DenyCIDRs:             append([]string(nil), cfg.DenyCIDRs...),
			AllowSpecialAddresses: cfg.AllowSpecialAddresses,
		})
	}
	sort.Slice(targets, func(i, j int) bool {
		return discoverySiteTargetKey(targets[i]) < discoverySiteTargetKey(targets[j])
	})
	limitReached := len(targets) > cfg.MaxTargets
	if limitReached {
		targets = append([]SiteTargetConfig(nil), targets[:cfg.MaxTargets]...)
	}
	observation.Targets = len(targets)
	observation.LimitReached = limitReached
	if limitReached {
		observation.Error = "target catalog target limit reached"
	}
	return targets, observation
}

func discoveryCatalogQueryURL(cfg TargetCatalogConfig) (*url.URL, string, error) {
	parsed, err := url.Parse(strings.TrimSpace(cfg.PrometheusURL))
	if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, "", fmt.Errorf("invalid or unsafe target catalog Prometheus URL")
	}
	requestHost := discoveryHostname(parsed.Hostname())
	if requestHost == "" || net.ParseIP(cfg.Address) == nil {
		return nil, "", fmt.Errorf("target catalog requires a numeric pinned address")
	}
	cleanPath := strings.TrimSuffix(parsed.EscapedPath(), "/")
	if !strings.HasSuffix(cleanPath, "/api/v1/query") {
		cleanPath += "/api/v1/query"
	}
	parsed.Path = cleanPath
	parsed.RawPath = ""
	query := parsed.Query()
	query.Set("query", fmt.Sprintf(
		`max by (domain, listen, tls) (dnsnetscapeatlas_vhost_info and on (host) ((time() - dnsnetscapeatlas_snapshot_timestamp_seconds) < %d))`,
		cfg.FreshnessSeconds,
	))
	parsed.RawQuery = query.Encode()
	return parsed, requestHost, nil
}

func normalizeDiscoveryCatalogAddress(value string) string {
	value = strings.Trim(strings.TrimSpace(value), "[]")
	if parsed := net.ParseIP(value); parsed != nil {
		return parsed.String()
	}
	return ""
}

func normalizeDiscoveryCatalogDomains(values []string, limit int) []string {
	var result []string
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "*" {
			result = append(result, value)
		} else {
			value = strings.TrimPrefix(value, "*.")
			value = strings.Trim(value, ".")
			if isDiscoveryDNSName(value) && net.ParseIP(value) == nil {
				result = append(result, value)
			}
		}
		if limit > 0 && len(result) >= limit {
			break
		}
	}
	return discoveryUniqueTrimmed(result)
}

func discoveryCatalogDomainAllowed(domain string, rules []string) bool {
	domain = discoveryHostname(domain)
	for _, rule := range rules {
		rule = strings.Trim(strings.ToLower(strings.TrimSpace(rule)), ".")
		if rule == "*" || domain == rule || strings.HasSuffix(domain, "."+rule) {
			return true
		}
	}
	return false
}

func discoveryCleanEnvironmentName(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	for index, character := range value {
		if (character >= 'A' && character <= 'Z') || character == '_' ||
			(index > 0 && character >= '0' && character <= '9') {
			continue
		}
		return ""
	}
	return value
}
