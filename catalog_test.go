package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDiscoveryCatalogBuildsBoundedVHostTargetsThroughPinnedAddress(t *testing.T) {
	t.Setenv("ATLAS_TEST_CATALOG_TOKEN", "catalog-secret")
	var requests atomic.Int32
	var requestFailure atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		if request.Method != http.MethodGet {
			requestFailure.Store("catalog request was not GET")
		}
		if request.URL.Path != "/prometheus/api/v1/query" {
			requestFailure.Store("catalog API path = " + request.URL.Path)
		}
		query := request.URL.Query().Get("query")
		if !strings.Contains(query, "dnsnetscapeatlas_vhost_info") ||
			strings.Contains(query, "site_probe_info") ||
			!strings.Contains(query, "< 600") {
			requestFailure.Store("unsafe or recursive catalog query = " + query)
		}
		if request.Header.Get("Authorization") != "Bearer catalog-secret" {
			requestFailure.Store("catalog bearer token was not sourced from the configured environment")
		}
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType": "vector",
				"result": []any{
					map[string]any{"metric": map[string]string{
						"domain": "portal.example.test", "listen": "443 ssl", "tls": "true",
					}},
					map[string]any{"metric": map[string]string{
						"domain": "portal.example.test", "listen": "443 ssl", "tls": "true",
					}},
					map[string]any{"metric": map[string]string{
						"domain": "api.example.test", "listen": "8080", "tls": "false",
					}},
					map[string]any{"metric": map[string]string{
						"domain": "admin.untrusted.test", "listen": "8443 ssl", "tls": "true",
					}},
				},
			},
		})
	}))
	defer server.Close()
	parsed, _ := url.Parse(server.URL)

	now := time.Date(2026, 7, 30, 12, 0, 0, 0, time.UTC)
	targets, observation := collectDiscoveryCatalogTargets(TargetCatalogConfig{
		Enabled:                true,
		PrometheusURL:          "http://catalog.invalid:" + parsed.Port() + "/prometheus",
		Address:                "127.0.0.1",
		AllowedDomains:         []string{"example.test"},
		Resolvers:              []string{"corp-dns"},
		AllowCIDRs:             []string{"10.0.0.0/8", "203.0.113.0/24"},
		DenyCIDRs:              []string{"10.255.0.0/16"},
		TimeoutMilliseconds:    2000,
		FreshnessSeconds:       600,
		MaxTargets:             2,
		BearerTokenEnvironment: "ATLAS_TEST_CATALOG_TOKEN",
	}, []string{"/health"}, now)
	if !observation.Enabled || !observation.Up || observation.Targets != 2 ||
		observation.LimitReached || observation.Error != "" || !observation.ObservedAt.Equal(now) {
		t.Fatalf("catalog observation = %#v", observation)
	}
	if requests.Load() != 1 {
		t.Fatalf("catalog requests = %d", requests.Load())
	}
	if value := requestFailure.Load(); value != nil {
		t.Fatal(value)
	}
	if len(targets) != 2 {
		t.Fatalf("catalog targets = %#v", targets)
	}
	got := map[string]SiteTargetConfig{}
	for _, target := range targets {
		got[target.Host] = target
	}
	if target := got["portal.example.test"]; target.URL != "https://portal.example.test/" ||
		target.Source != "prometheus_vhost_catalog" ||
		strings.Join(target.Resolvers, ",") != "corp-dns" ||
		strings.Join(target.Paths, ",") != "/health" ||
		strings.Join(target.AllowCIDRs, ",") != "10.0.0.0/8,203.0.113.0/24" ||
		strings.Join(target.DenyCIDRs, ",") != "10.255.0.0/16" {
		t.Fatalf("portal catalog target = %#v", target)
	}
	if target := got["api.example.test"]; target.URL != "http://api.example.test:8080/" {
		t.Fatalf("API catalog target = %#v", target)
	}
	if _, exists := got["admin.untrusted.test"]; exists {
		t.Fatal("catalog allowed a domain outside allowed_domains")
	}
}

func TestDiscoveryCatalogFailsClosedWithoutAllowlistOrPinnedAddress(t *testing.T) {
	targets, observation := collectDiscoveryCatalogTargets(TargetCatalogConfig{
		Enabled:       true,
		PrometheusURL: "https://prometheus.example.test",
		Address:       "192.0.2.10",
	}, nil, time.Now().UTC())
	if len(targets) != 0 || observation.Up ||
		!strings.Contains(observation.Error, "allowed_domains") {
		t.Fatalf("catalog did not fail closed without a domain allowlist: %#v %#v", targets, observation)
	}

	targets, observation = collectDiscoveryCatalogTargets(TargetCatalogConfig{
		Enabled:        true,
		PrometheusURL:  "https://prometheus.example.test",
		AllowedDomains: []string{"example.test"},
	}, nil, time.Now().UTC())
	if len(targets) != 0 || observation.Up ||
		!strings.Contains(observation.Error, "numeric pinned address") {
		t.Fatalf("catalog did not fail closed without a pinned IP: %#v %#v", targets, observation)
	}
}

func TestDiscoveryCatalogLimitIsDeterministicAfterSorting(t *testing.T) {
	var requestNumber atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		firstOrder := []string{"zeta.example.test", "alpha.example.test", "beta.example.test"}
		secondOrder := []string{"beta.example.test", "zeta.example.test", "alpha.example.test"}
		order := firstOrder
		if requestNumber.Add(1)%2 == 0 {
			order = secondOrder
		}
		result := make([]any, 0, len(order))
		for _, domain := range order {
			result = append(result, map[string]any{"metric": map[string]string{
				"domain": domain,
				"listen": "443 ssl",
				"tls":    "true",
			}})
		}
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType": "vector",
				"result":     result,
			},
		})
	}))
	defer server.Close()
	parsed, _ := url.Parse(server.URL)
	cfg := TargetCatalogConfig{
		Enabled:        true,
		PrometheusURL:  "http://catalog.invalid:" + parsed.Port(),
		Address:        "127.0.0.1",
		AllowedDomains: []string{"example.test"},
		MaxTargets:     2,
	}
	now := time.Date(2026, 7, 30, 12, 1, 0, 0, time.UTC)
	first, firstObservation := collectDiscoveryCatalogTargets(cfg, nil, now)
	second, secondObservation := collectDiscoveryCatalogTargets(cfg, nil, now)
	targetHosts := func(targets []SiteTargetConfig) string {
		hosts := make([]string, 0, len(targets))
		for _, target := range targets {
			hosts = append(hosts, target.Host)
		}
		return strings.Join(hosts, ",")
	}
	if got := targetHosts(first); got != "alpha.example.test,beta.example.test" {
		t.Fatalf("first bounded catalog result = %q", got)
	}
	if got := targetHosts(second); got != targetHosts(first) {
		t.Fatalf("catalog limit depends on Prometheus row order: first=%q second=%q", targetHosts(first), got)
	}
	for _, observation := range []TargetCatalogObservation{firstObservation, secondObservation} {
		if !observation.Up || observation.Targets != 2 || !observation.LimitReached ||
			discoveryMetricErrorClass(observation.Error) != "limit_reached" {
			t.Fatalf("bounded catalog observation = %#v", observation)
		}
	}
}

func TestDiscoveryCatalogDomainRulesAreExplicit(t *testing.T) {
	rules := normalizeDiscoveryCatalogDomains(
		[]string{"*.Example.Test", "portal", "*.$bad", "192.0.2.1"},
		10,
	)
	if got := strings.Join(rules, ","); got != "example.test,portal" {
		t.Fatalf("catalog domain rules = %q", got)
	}
	if !discoveryCatalogDomainAllowed("api.example.test", rules) ||
		!discoveryCatalogDomainAllowed("portal", rules) ||
		discoveryCatalogDomainAllowed("example.invalid", rules) {
		t.Fatalf("catalog domain matching failed for %#v", rules)
	}
}
