package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseEndpoint(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want Endpoint
		ok   bool
	}{
		{name: "IPv4", raw: "192.168.10.15:443", want: Endpoint{IP: "192.168.10.15", Port: 443}, ok: true},
		{name: "IPv6", raw: "[2001:db8::15]:8443", want: Endpoint{IP: "2001:db8::15", Port: 8443}, ok: true},
		{name: "wildcard", raw: "*:53", want: Endpoint{IP: "0.0.0.0", Port: 53}, ok: true},
		{name: "peer wildcard", raw: "0.0.0.0:*", ok: false},
		{name: "socket info", raw: "rtt:0.215/0.031", ok: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := parseEndpoint(tt.raw)
			if ok != tt.ok || got != tt.want {
				t.Fatalf("parseEndpoint(%q) = %#v, %v; want %#v, %v", tt.raw, got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestParseSocketsOutputAndRates(t *testing.T) {
	out := "ESTAB 0 0 10.42.1.15:49151 198.51.100.57:443 users:((\"python\",pid=123,fd=7))\n" +
		"\t cubic bytes_sent:3500 bytes_acked:3000 bytes_received:7000 send 8Mbps\n"
	sockets := parseSocketsOutput(out, "tcp")
	if len(sockets) != 1 {
		t.Fatalf("got %d sockets, want 1", len(sockets))
	}
	if sockets[0].ProcessName != "python" || sockets[0].PID != 123 {
		t.Fatalf("unexpected process data: %#v", sockets[0])
	}
	if sockets[0].State != "ESTAB" {
		t.Fatalf("socket state = %q, want ESTAB", sockets[0].State)
	}
	if sockets[0].TxBPS != 8_000_000 || sockets[0].BytesSent != 3500 || sockets[0].BytesRecv != 7000 {
		t.Fatalf("unexpected socket counters: %#v", sockets[0])
	}

	now := time.Date(2026, 7, 22, 12, 0, 2, 0, time.UTC)
	state := AgentState{SocketCounters: map[string]SocketCounter{
		socketCounterKey(sockets[0]): {
			BytesSent:       2500,
			BytesReceived:   5000,
			HasBytesSent:    true,
			HasBytesReceive: true,
			ObservedAt:      now.Add(-2 * time.Second),
		},
	}}
	applySocketRates(&state, sockets, now)
	if sockets[0].TxBPS != 4000 || sockets[0].RxBPS != 8000 {
		t.Fatalf("rates = tx %d rx %d; want tx 4000 rx 8000", sockets[0].TxBPS, sockets[0].RxBPS)
	}
}

func TestTimeWaitSocketRetainsFlowWithoutActiveConnection(t *testing.T) {
	sockets := parseSocketsOutput("TIME-WAIT 0 0 10.42.1.58:49151 10.42.1.61:443\n", "tcp")
	if len(sockets) != 1 || sockets[0].State != "TIME-WAIT" {
		t.Fatalf("unexpected sockets: %#v", sockets)
	}

	flow := socketToFlow(testConfig(t), sockets[0], nil, nil, time.Now())
	if flow == nil {
		t.Fatal("socketToFlow returned nil")
	}
	if flow.SourceIP != "10.42.1.58" || flow.TargetIP != "10.42.1.61" || flow.TargetPort != 443 {
		t.Fatalf("unexpected flow direction: %#v", flow)
	}
	if flow.ActiveConnections != 0 {
		t.Fatalf("TIME-WAIT active connections = %d, want 0", flow.ActiveConnections)
	}
	if !flow.SourceLocal || flow.TargetLocal {
		t.Fatalf("outbound flow local endpoints = source %t target %t; want true false", flow.SourceLocal, flow.TargetLocal)
	}
}

func TestSocketToFlowInboundUsesWireDirection(t *testing.T) {
	cfg := testConfig(t)
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	sock := SocketRow{
		Protocol:    "tcp",
		LocalIP:     "198.51.100.57",
		LocalPort:   443,
		RemoteIP:    "198.51.100.45",
		RemotePort:  49151,
		ProcessName: "nginx",
		TxBPS:       2000,
		RxBPS:       9000,
	}
	listeners := map[string]Listener{
		"tcp/443": {Protocol: "tcp", Port: 443, ProcessName: "nginx"},
	}

	flow := socketToFlow(cfg, sock, listeners, nil, now)
	if flow == nil {
		t.Fatal("socketToFlow returned nil")
	}
	if flow.SourceID != "office-nat" || flow.TargetID != cfg.HostID || flow.TargetPort != 443 {
		t.Fatalf("unexpected direction: %#v", flow)
	}
	if flow.TxBPS != 9000 || flow.RxBPS != 2000 {
		t.Fatalf("wire rates = tx %d rx %d; want tx 9000 rx 2000", flow.TxBPS, flow.RxBPS)
	}
	if flow.SourceProcess != "" || flow.TargetProcess != "nginx" {
		t.Fatalf("unexpected process roles: source %q target %q", flow.SourceProcess, flow.TargetProcess)
	}
	if flow.SourceLocal || !flow.TargetLocal {
		t.Fatalf("inbound flow local endpoints = source %t target %t; want false true", flow.SourceLocal, flow.TargetLocal)
	}
}

func TestPeerFilterKeepsOnlyConfiguredRemoteNetworks(t *testing.T) {
	cfg := testConfig(t)
	company := SocketRow{LocalIP: "198.51.100.57", RemoteIP: "198.51.100.45"}
	internet := SocketRow{LocalIP: "198.51.100.57", RemoteIP: "8.8.8.8"}
	if !keepSocket(cfg, company) {
		t.Fatal("company peer was filtered out")
	}
	if keepSocket(cfg, internet) {
		t.Fatal("unconfigured internet peer was retained")
	}
}

func TestLoadConfigRejectsUnsafeFilterConfiguration(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
	}{
		{
			name: "unknown mode",
			cfg: Config{HostID: "host", FlowFilter: FlowFilterConfig{
				Mode: "perr", IncludeCIDR: []string{"10.0.0.0/8"},
			}},
		},
		{
			name: "empty peer allowlist",
			cfg: Config{
				HostID: "host", AutoDiscoverLocalSubnets: boolPointer(false),
				FlowFilter: FlowFilterConfig{Mode: "peer"},
			},
		},
		{
			name: "invalid known host IP",
			cfg: Config{HostID: "host", FlowFilter: FlowFilterConfig{Mode: "all"}, KnownHosts: []KnownHost{
				{ID: "bad", IPs: []string{"not-an-ip"}},
			}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := atomicWriteJSON(path, tt.cfg); err != nil {
				t.Fatal(err)
			}
			if _, err := loadConfig(path); err == nil {
				t.Fatal("loadConfig accepted invalid configuration")
			}
		})
	}
}

func TestLoadConfigUsesSystemHostname(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := atomicWriteJSON(path, Config{FlowFilter: FlowFilterConfig{Mode: "all"}}); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	interfaces, _ := collectNetworkInterfaces(nil, nil)
	routes, _ := collectRoutes()
	wantID := automaticHostID(want, interfaces, routes)
	if cfg.HostID != wantID || cfg.HostName != want {
		t.Fatalf("auto hostname = id %q name %q; want id %q name %q", cfg.HostID, cfg.HostName, wantID, want)
	}
	if cfg.ReverseDNS.Enabled == nil || *cfg.ReverseDNS.Enabled || cfg.ReverseDNS.TimeoutMilliseconds != defaultReverseDNSTimeoutMilliseconds {
		t.Fatalf("unexpected reverse DNS defaults: %#v", cfg.ReverseDNS)
	}
	if cfg.MetricsIntervalSec != minAutomaticMetricsIntervalSeconds ||
		cfg.MetricsJitterMinutes != defaultMetricsJitterMinutes {
		t.Fatalf("unsafe automatic metrics defaults: %#v", cfg.Config)
	}
}

func TestLoadConfigDoesNotRewriteConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := Config{
		HostID:                   "read-only-agent",
		AutoDiscoverLocalSubnets: boolPointer(true),
		FlowFilter:               FlowFilterConfig{Mode: "all"},
	}
	if err := atomicWriteJSON(path, cfg); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("loadConfig modified the agent configuration")
	}
}

func TestResolvedHostZoneUsesLocalIP(t *testing.T) {
	network, err := parseNamedCIDR("internal", "10.42.1.0/24")
	if err != nil {
		t.Fatal(err)
	}
	cfg := CompiledConfig{Config: Config{Zone: "auto"}, localNets: []NamedNet{network}}
	if got := resolvedHostZone(cfg, []string{"10.42.1.42"}); got != "internal" {
		t.Fatalf("resolved zone = %q, want internal", got)
	}
	if got := resolvedHostZone(cfg, []string{"10.42.1.42", "8.8.8.8"}); got != "mixed" {
		t.Fatalf("resolved zone = %q, want mixed", got)
	}
}

func TestResolvedHostZoneIgnoresExternalVPNAddressForPlacement(t *testing.T) {
	network, err := parseNamedCIDR("internal", "10.101.14.0/24")
	if err != nil {
		t.Fatal(err)
	}
	cfg := CompiledConfig{
		Config:    Config{Zone: "auto"},
		localNets: []NamedNet{network},
	}
	interfaces := []NetworkInterfaceSnapshot{
		{
			Name: "Ethernet",
			Addresses: []InterfaceAddress{{
				IP: "10.101.14.10", CIDR: "10.101.14.10/24",
			}},
		},
		{
			Name: "OpenVPN Data Channel Offload",
			Addresses: []InterfaceAddress{{
				IP: "15.8.0.3", CIDR: "15.8.0.3/24",
			}},
		},
	}
	if got := resolvedHostZoneFromInterfaces(cfg, interfaces, nil); got != "internal" {
		t.Fatalf("VPN address changed host placement to %q, want internal", got)
	}

	interfaces = append(interfaces, NetworkInterfaceSnapshot{
		Name: "Ethernet 2",
		Addresses: []InterfaceAddress{{
			IP: "198.51.100.55", CIDR: "198.51.100.55/24",
		}},
	})
	if got := resolvedHostZoneFromInterfaces(cfg, interfaces, nil); got != "mixed" {
		t.Fatalf("physical external address produced %q, want mixed", got)
	}

	cfg.Zone = "external"
	if got := resolvedHostZoneFromInterfaces(cfg, interfaces[:2], nil); got != "external" {
		t.Fatalf("explicit zone was ignored: got %q", got)
	}
}

func TestSocketToFlowResolvesAutomaticLocalZone(t *testing.T) {
	network, err := parseNamedCIDR("internal", "10.42.1.0/24")
	if err != nil {
		t.Fatal(err)
	}
	cfg := CompiledConfig{
		Config:      Config{HostID: "host-a", HostName: "host-a", Zone: "auto"},
		includeNets: []NamedNet{network}, localNets: []NamedNet{network}, knownByIP: map[string]KnownHost{},
	}
	flow := socketToFlow(cfg, SocketRow{
		Protocol: "tcp", LocalIP: "10.42.1.42", LocalPort: 50123,
		RemoteIP: "203.0.113.54", RemotePort: 443,
	}, nil, nil, time.Now())
	if flow == nil {
		t.Fatal("socketToFlow returned nil")
	}
	if flow.SourceZone != "internal" || flow.SourceSubnet != "10.42.1.0/24" || flow.TargetZone != "external" {
		t.Fatalf("unexpected flow placement: %#v", flow)
	}
}

func TestSocketToFlowRecordsInternalGateway(t *testing.T) {
	internal, err := parseNamedCIDR("internal", "10.42.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	cfg := CompiledConfig{
		Config:    Config{HostID: "source", HostName: "source", Zone: "internal"},
		localNets: []NamedNet{internal}, knownByIP: map[string]KnownHost{},
	}
	routes, err := parseLinuxRoutesJSON(`[
		{"dst":"10.42.2.0/24","gateway":"10.42.2.1","dev":"eth0","metric":50},
		{"dst":"default","gateway":"203.0.113.1","dev":"eth0","metric":100}
	]`)
	if err != nil {
		t.Fatal(err)
	}
	flow := socketToFlow(cfg, SocketRow{
		Protocol: "tcp", LocalIP: "10.42.3.10", LocalPort: 40000,
		RemoteIP: "10.42.2.3", RemotePort: 443,
	}, nil, routes, time.Now())
	if flow == nil {
		t.Fatal("socketToFlow returned nil")
	}
	if flow.GatewayIP != "10.42.2.1" || flow.GatewayInterface != "eth0" || flow.GatewayZone != "internal" {
		t.Fatalf("gateway = %#v, want 10.42.2.1 through eth0", flow)
	}
}

func TestRoutesSelectLongestPrefixAndParseTextFallback(t *testing.T) {
	routes, err := parseLinuxRoutesText("default via 203.0.113.1 dev eth0 metric 100\n10.42.2.0/24 via 10.42.2.1 dev eth1 metric 20\n")
	if err != nil {
		t.Fatal(err)
	}
	if route := gatewayForDestination(routes, "10.42.2.3"); route.Gateway != "10.42.2.1" || route.Interface != "eth1" {
		t.Fatalf("specific route = %#v", route)
	}
	if route := gatewayForDestination(routes, "8.8.8.8"); route.Gateway != "203.0.113.1" {
		t.Fatalf("default route = %#v", route)
	}
}

func TestSocketToFlowRecordsDefaultGatewayForExternalTraffic(t *testing.T) {
	cfg := testConfig(t)
	cfg.FlowFilter.Mode = "all"
	routes, err := parseLinuxRoutesText("default via 10.42.1.1 dev eth0 metric 100\n")
	if err != nil {
		t.Fatal(err)
	}
	flow := socketToFlow(cfg, SocketRow{
		Protocol: "tcp", LocalIP: "10.42.1.58", LocalPort: 40000,
		RemoteIP: "203.0.113.54", RemotePort: 443,
	}, nil, routes, time.Now())
	if flow == nil {
		t.Fatal("socketToFlow returned nil")
	}
	if flow.GatewayIP != "10.42.1.1" || flow.GatewayInterface != "eth0" {
		t.Fatalf("external flow gateway = %#v, want 10.42.1.1 through eth0", flow)
	}
}

func TestGatewayObservationsAssociateGatewayWithInterfaceAndDestinationSubnets(t *testing.T) {
	internal, err := parseNamedCIDR("internal", "10.100.1.0/24")
	if err != nil {
		t.Fatal(err)
	}
	cfg := CompiledConfig{
		Config:    Config{HostID: "agent-1", HostName: "agent-1"},
		localNets: []NamedNet{internal}, knownByIP: map[string]KnownHost{},
	}
	interfaces := []NetworkInterfaceSnapshot{{
		Name: "eth0",
		Addresses: []InterfaceAddress{{
			IP: "10.100.1.2", CIDR: "10.100.1.2/24", Subnet: "10.100.1.0/24",
		}},
	}}
	routes, err := parseLinuxRoutesText(
		"default via 10.100.1.1 dev eth0 metric 100\n" +
			"10.200.0.0/16 via 10.100.1.1 dev eth0 metric 20\n",
	)
	if err != nil {
		t.Fatal(err)
	}
	got := gatewayObservations(cfg, interfaces, routes)
	if len(got) != 2 {
		t.Fatalf("gateway observations = %#v, want two routes", got)
	}
	for _, gateway := range got {
		if gateway.IP != "10.100.1.1" || gateway.Subnet != "10.100.1.0/24" || gateway.Interface != "eth0" {
			t.Fatalf("unexpected gateway observation: %#v", gateway)
		}
	}
	if got[0].DestinationSubnet != "10.200.0.0/16" || got[1].DestinationSubnet != "0.0.0.0/0" {
		t.Fatalf("route destinations were not retained: %#v", got)
	}
}

func TestOutboundSkipsUnmanagedExternalTraffic(t *testing.T) {
	company, err := parseNamedCIDR("company-public", "203.0.113.54/32")
	if err != nil {
		t.Fatal(err)
	}
	cfg := CompiledConfig{
		Config:            Config{HostID: "agent", HostName: "agent", Zone: "internal", FlowFilter: FlowFilterConfig{Mode: "all"}},
		companyPublicNets: []NamedNet{company},
		knownByIP: map[string]KnownHost{
			"198.51.100.80": {ID: "external-agent", Name: "external-agent", IPs: []string{"198.51.100.80"}},
		},
	}
	if shouldCaptureSocket(cfg, SocketRow{Protocol: "tcp", LocalIP: "203.0.113.5", LocalPort: 40000, RemoteIP: "8.8.8.8", RemotePort: 443}, nil) {
		t.Fatal("outbound connection to unmanaged external IP was retained")
	}
	if !shouldCaptureSocket(cfg, SocketRow{Protocol: "tcp", LocalIP: "203.0.113.5", LocalPort: 40000, RemoteIP: "203.0.113.54", RemotePort: 443}, nil) {
		t.Fatal("outbound connection to company public IP was filtered")
	}
	if !shouldCaptureSocket(cfg, SocketRow{Protocol: "tcp", LocalIP: "203.0.113.5", LocalPort: 40000, RemoteIP: "198.51.100.80", RemotePort: 443}, nil) {
		t.Fatal("outbound connection to known external agent was filtered")
	}
	listeners := map[string]Listener{"tcp/443": {Protocol: "tcp", Port: 443}}
	if shouldCaptureSocket(cfg, SocketRow{Protocol: "tcp", LocalIP: "203.0.113.5", LocalPort: 443, RemoteIP: "8.8.8.8", RemotePort: 40000}, listeners) {
		t.Fatal("inbound connection from unmanaged external IP was retained")
	}
	if !shouldCaptureSocket(cfg, SocketRow{Protocol: "tcp", LocalIP: "203.0.113.5", LocalPort: 443, RemoteIP: "198.51.100.80", RemotePort: 40000}, listeners) {
		t.Fatal("inbound connection from known external agent was filtered")
	}
	flows := map[string]*FlowRecord{
		"old-unmanaged": {SourceID: cfg.HostID, TargetIP: "8.8.8.8", TargetZone: "external"},
		"company":       {SourceID: cfg.HostID, TargetIP: "203.0.113.54", TargetZone: "external"},
		"agent":         {SourceID: cfg.HostID, TargetIP: "198.51.100.80", TargetZone: "external"},
		"inbound":       {SourceID: "ip:8.8.8.8", SourceIP: "8.8.8.8", SourceZone: "external", TargetID: cfg.HostID, TargetIP: "10.42.1.42", TargetZone: "internal"},
	}
	pruneSuppressedFlows(cfg, flows)
	if flows["old-unmanaged"] != nil || flows["inbound"] != nil || flows["company"] == nil || flows["agent"] == nil {
		t.Fatalf("unexpected retained flows: %#v", flows)
	}
}

func TestResolveAutomaticHostNameUsesOwnPTRAndCachesIt(t *testing.T) {
	enabled := true
	cfg := CompiledConfig{
		Config: Config{
			HostName: "app-agent-01",
			ReverseDNS: ReverseDNSConfig{
				Enabled: &enabled, TimeoutMilliseconds: 100,
				SuccessTTLSeconds: 3600, FailureTTLSeconds: 60,
			},
		},
		autoHostName: true,
	}
	interfaces := []NetworkInterfaceSnapshot{{
		Name:      "eth0",
		Addresses: []InterfaceAddress{{IP: "10.42.1.58"}},
	}}
	resolver := &fakeAddressResolver{names: map[string][]string{
		"10.42.1.58": {"api.example.test."},
	}}
	state := AgentState{}
	now := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	if got := resolveAutomaticHostName(cfg, &state, interfaces, now, resolver); got != "api.example.test" {
		t.Fatalf("automatic hostname = %q, want api.example.test", got)
	}
	if got := resolveAutomaticHostName(cfg, &state, interfaces, now.Add(time.Minute), resolver); got != "api.example.test" {
		t.Fatalf("cached automatic hostname = %q, want api.example.test", got)
	}
	if resolver.callCount("10.42.1.58") != 1 {
		t.Fatalf("own address was looked up %d times, want 1", resolver.callCount("10.42.1.58"))
	}

	cfg.autoHostName = false
	if got := resolveAutomaticHostName(cfg, &state, interfaces, now, resolver); got != "app-agent-01" {
		t.Fatalf("manual hostname was overwritten: %q", got)
	}
}

func TestResolvePeerHostnamesCachesResultAndKeepsStableNodeID(t *testing.T) {
	enabled := true
	cfg := CompiledConfig{
		Config: Config{
			HostID: "agent-1", HostName: "agent-1", Zone: "internal",
			FlowFilter: FlowFilterConfig{Mode: "all"},
			ReverseDNS: ReverseDNSConfig{
				Enabled: &enabled, TimeoutMilliseconds: 100,
				SuccessTTLSeconds: 3600, FailureTTLSeconds: 60, MaxLookupsPerCycle: 4,
			},
		},
		knownByIP: map[string]KnownHost{
			"10.0.0.3": {ID: "configured", Name: "configured.internal", Zone: "internal"},
		},
	}
	resolver := &fakeAddressResolver{names: map[string][]string{
		"10.0.0.2": {"db.internal.", "DB.INTERNAL."},
		"10.0.0.3": {"must-not-be-used.internal."},
	}}
	state := AgentState{HostnameCache: map[string]HostnameCacheEntry{}}
	sockets := []SocketRow{
		{Protocol: "tcp", LocalIP: "10.0.0.1", LocalPort: 50001, RemoteIP: "10.0.0.2", RemotePort: 5432},
		{Protocol: "tcp", LocalIP: "10.0.0.1", LocalPort: 50002, RemoteIP: "10.0.0.2", RemotePort: 5432},
		{Protocol: "tcp", LocalIP: "10.0.0.1", LocalPort: 50003, RemoteIP: "10.0.0.3", RemotePort: 443},
	}
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)

	resolved := resolvePeerHostnames(cfg, &state, sockets, now, resolver)
	if resolved["10.0.0.2"] != "db.internal" {
		t.Fatalf("resolved hostname = %q, want db.internal", resolved["10.0.0.2"])
	}
	if resolver.callCount("10.0.0.2") != 1 || resolver.callCount("10.0.0.3") != 0 {
		t.Fatalf("unexpected reverse DNS calls: %#v", resolver.calls)
	}

	if again := resolvePeerHostnames(cfg, &state, sockets, now.Add(time.Minute), resolver); again["10.0.0.2"] != "db.internal" {
		t.Fatalf("cached hostname = %q, want db.internal", again["10.0.0.2"])
	}
	if resolver.callCount("10.0.0.2") != 1 {
		t.Fatalf("cached address was looked up again: %#v", resolver.calls)
	}

	cfg.resolvedByIP = resolved
	flow := socketToFlow(cfg, sockets[0], nil, nil, now)
	if flow == nil {
		t.Fatal("socketToFlow returned nil")
	}
	if flow.TargetID != "ip:10.0.0.2" || flow.TargetName != "db.internal" {
		t.Fatalf("resolved flow endpoint = id %q name %q", flow.TargetID, flow.TargetName)
	}
}

func TestHostnameCachePersistsInAgentState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "atlas-agent-state.json")
	checkedAt := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	state := AgentState{
		HostnameCache: map[string]HostnameCacheEntry{
			"10.42.1.61": {Name: "metrics.example.test", CheckedAt: checkedAt},
		},
		ExtendedSystem:              ExtendedSystemSnapshot{CPUModel: "Example CPU", LogicalCPUs: 8},
		LastExtendedSystemAt:        checkedAt,
		LastAutomaticMetricsAttempt: checkedAt.Add(time.Hour),
		NextAutomaticMetricsAttempt: checkedAt.Add(2 * time.Hour),
	}
	if err := saveAgentState(path, state); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadAgentState(path)
	if err != nil {
		t.Fatal(err)
	}
	entry := loaded.HostnameCache["10.42.1.61"]
	if entry.Name != "metrics.example.test" || !entry.CheckedAt.Equal(checkedAt) {
		t.Fatalf("unexpected cached hostname: %#v", entry)
	}
	if !loaded.LastAutomaticMetricsAttempt.Equal(state.LastAutomaticMetricsAttempt) ||
		!loaded.NextAutomaticMetricsAttempt.Equal(state.NextAutomaticMetricsAttempt) {
		t.Fatalf("automatic metrics schedule was not persisted: %#v", loaded)
	}
	if loaded.ExtendedSystem.CPUModel != "Example CPU" ||
		!loaded.LastExtendedSystemAt.Equal(state.LastExtendedSystemAt) {
		t.Fatalf("extended system cache was not persisted: %#v", loaded)
	}
}

func TestAgentStateLockPreventsConcurrentWriters(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "atlas-agent-state.json")
	first, err := acquireAgentStateLock(statePath, "run", "/etc/atlas-agent.json")
	if err != nil {
		t.Fatal(err)
	}
	if second, secondErr := acquireAgentStateLock(statePath, "collect", "/etc/atlas-agent.json"); secondErr == nil {
		_ = second.Close()
		_ = first.Close()
		t.Fatal("second writer acquired the same agent state")
	} else {
		var busy *agentStateInUseError
		if !errors.As(secondErr, &busy) || busy.Owner == nil {
			t.Fatalf("contention error does not expose lock owner: %T %v", secondErr, secondErr)
		}
		if busy.Owner.PID != os.Getpid() || busy.Owner.Operation != "run" ||
			busy.Owner.Version != version {
			t.Fatalf("unexpected lock owner metadata: %#v", busy.Owner)
		}
		message := secondErr.Error()
		if !strings.Contains(message, "--no-state") ||
			!strings.Contains(message, "stopping the owning service") {
			t.Fatalf("collect contention is not actionable: %s", message)
		}
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	third, err := acquireAgentStateLock(statePath, "run", "/etc/atlas-agent.json")
	if err != nil {
		t.Fatalf("state lock was not released: %v", err)
	}
	if err := third.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAgentStateLockIgnoresStaleMetadataWithoutOSLock(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "atlas-agent-state.json")
	lockPath := statePath + ".lock"
	stale := `{"schema_version":1,"pid":999999,"operation":"run","version":"old","state_path":"stale"}`
	if err := os.WriteFile(lockPath, []byte(stale), 0o600); err != nil {
		t.Fatal(err)
	}

	lock, err := acquireAgentStateLock(statePath, "collect", "/tmp/atlas-agent.json")
	if err != nil {
		t.Fatalf("stale metadata blocked a live acquisition: %v", err)
	}
	defer lock.Close()

	owner := readAgentStateLockOwner(lockPath)
	if owner == nil || owner.PID != os.Getpid() || owner.Operation != "collect" ||
		owner.StatePath != cleanDiagnosticPath(statePath) {
		t.Fatalf("stale metadata was not replaced: %#v", owner)
	}
}

func TestRunStateLockErrorDirectsOperatorToService(t *testing.T) {
	err := (&agentStateInUseError{
		Operation: "run",
		StatePath: "/opt/dnsnetscapeatlas/atlas-agent-state.json",
		Owner: &agentStateLockOwner{
			PID:       42,
			Operation: "run",
			Version:   "0.2.25",
		},
	}).Error()
	if !strings.Contains(err, "do not start a second writer") ||
		!strings.Contains(err, "systemctl status dnsnetscapeatlas.service") ||
		!strings.Contains(err, "systemctl restart dnsnetscapeatlas.service") {
		t.Fatalf("run contention is not actionable: %s", err)
	}
}

func TestSampleConfigTargetsMetricsGateway(t *testing.T) {
	cfg := sampleConfig()
	if cfg.HostID != "" || cfg.HostName != "" || cfg.Zone != "auto" {
		t.Fatalf("sample config must use automatic host identity: %#v", cfg)
	}
	if cfg.MetricsURL != "" ||
		cfg.MetricsIntervalSec != minAutomaticMetricsIntervalSeconds ||
		cfg.MetricsJitterMinutes != defaultMetricsJitterMinutes {
		t.Fatalf("unexpected metrics settings: %#v", cfg)
	}
	if len(cfg.FlowFilter.IncludeCIDR) != 0 || len(cfg.Networks) != 0 {
		t.Fatalf("sample config must not include deployment-specific networks: %#v", cfg)
	}
	if cfg.FlowFilter.Mode != "all" || cfg.AutoDiscoverLocalSubnets == nil || !*cfg.AutoDiscoverLocalSubnets {
		t.Fatalf("automatic network discovery is not enabled: %#v", cfg)
	}
}

func TestAutomaticMetricsScheduleUsesStableMinuteAndMinuteMinimum(t *testing.T) {
	cfg := CompiledConfig{Config: Config{
		HostID: "agent-42", MetricsIntervalSec: 30, MetricsJitterMinutes: 60,
	}}
	now := time.Date(2026, 7, 27, 12, 17, 30, 0, time.UTC)
	first := initialAutomaticMetricsPush(now, cfg)
	again := initialAutomaticMetricsPush(now, cfg)
	if !first.Equal(again) || !first.After(now) {
		t.Fatalf("unstable initial metrics slot: %s and %s", first, again)
	}
	if first.Sub(now) > time.Minute {
		t.Fatalf("initial metrics slot %s is outside the next one-minute window", first)
	}

	state := AgentState{NextAutomaticMetricsAttempt: first}
	if automaticMetricsPushDue(first.Add(-time.Second), state, cfg) {
		t.Fatal("automatic push became due before its assigned slot")
	}
	if !automaticMetricsPushDue(first, state, cfg) {
		t.Fatal("automatic push was not due at its assigned slot")
	}
	state.LastAutomaticMetricsAttempt = first
	state.NextAutomaticMetricsAttempt = first.Add(30 * time.Second)
	if automaticMetricsPushDue(first.Add(30*time.Second), state, cfg) {
		t.Fatal("automatic metrics were allowed more often than once per minute")
	}
	state.NextAutomaticMetricsAttempt = first.Add(time.Minute)
	if !automaticMetricsPushDue(first.Add(time.Minute), state, cfg) {
		t.Fatal("automatic metrics were not allowed after one minute")
	}
}

func TestAutomaticHostIDUsesDefaultRouteInterface(t *testing.T) {
	interfaces := []NetworkInterfaceSnapshot{
		{Name: "docker0", Addresses: []InterfaceAddress{{IP: "172.17.0.1"}}},
		{Name: "eth0", Addresses: []InterfaceAddress{{IP: "10.42.1.61"}}},
	}
	_, defaultRoute, err := net.ParseCIDR("0.0.0.0/0")
	if err != nil {
		t.Fatal(err)
	}
	got := automaticHostID("repeated-name", interfaces, []RouteInfo{{
		Destination: defaultRoute, Gateway: "10.42.1.1", Interface: "eth0", Metric: 100,
	}})
	if got != "repeated-name@10.42.1.61" {
		t.Fatalf("automatic host id = %q, want repeated-name@10.42.1.61", got)
	}
}

func TestAutomaticHostIDUsesLowestMetricDefaultRoute(t *testing.T) {
	interfaces := []NetworkInterfaceSnapshot{
		{Name: "eth-a", Addresses: []InterfaceAddress{{IP: "10.42.1.10"}}},
		{Name: "eth-z", Addresses: []InterfaceAddress{{IP: "10.42.1.20"}}},
	}
	_, defaultRoute, err := net.ParseCIDR("0.0.0.0/0")
	if err != nil {
		t.Fatal(err)
	}
	got := automaticHostID("multi-homed", interfaces, []RouteInfo{
		{Destination: defaultRoute, Gateway: "10.42.1.1", Interface: "eth-a", Metric: 500},
		{Destination: defaultRoute, Gateway: "10.42.1.1", Interface: "eth-z", Metric: 10},
	})
	if got != "multi-homed@10.42.1.20" {
		t.Fatalf("automatic host id = %q; lower-metric default route was ignored", got)
	}
}

func TestDiscoveryCollectionScheduleUsesIndependentInterval(t *testing.T) {
	now := time.Date(2026, 7, 30, 12, 0, 0, 0, time.UTC)
	cfg := DiscoveryConfig{Enabled: true, IntervalSeconds: 300, Vantage: "corp-pc"}
	state := AgentState{
		LastDiscoveryAt:            now,
		DiscoveryConfigFingerprint: discoveryConfigFingerprint(cfg),
		Discovery: DiscoverySnapshot{
			Enabled: true, Vantage: "corp-pc", ObservedAt: now,
		},
	}
	if discoveryCollectionDue(cfg, &state, now.Add(299*time.Second), false) {
		t.Fatal("discovery became due before its own interval")
	}
	if !discoveryCollectionDue(cfg, &state, now.Add(300*time.Second), false) {
		t.Fatal("discovery was not due at its own interval")
	}
	if !discoveryCollectionDue(cfg, &state, now.Add(time.Second), true) {
		t.Fatal("forced manual collection did not refresh discovery")
	}
	cfg.Vantage = "external"
	if !discoveryCollectionDue(cfg, &state, now.Add(time.Second), false) {
		t.Fatal("vantage change did not invalidate cached discovery")
	}
	cfg.Vantage = "corp-pc"
	cfg.DNSNames = []string{"new-service.example.test"}
	if !discoveryCollectionDue(cfg, &state, now.Add(time.Second), false) {
		t.Fatal("target configuration change did not invalidate cached discovery")
	}
}

func TestDisabledDiscoveryInvalidatesCachedSnapshotForReenable(t *testing.T) {
	now := time.Date(2026, 7, 30, 12, 0, 0, 0, time.UTC)
	enabled := DiscoveryConfig{Enabled: true, IntervalSeconds: 300, Vantage: "corp-pc"}
	state := AgentState{
		LastDiscoveryAt:            now,
		DiscoveryConfigFingerprint: discoveryConfigFingerprint(enabled),
		Discovery: DiscoverySnapshot{
			Enabled: true, Vantage: "corp-pc", ObservedAt: now,
		},
		DiscoverySiteContent: map[string]DiscoverySiteContentState{
			"stable-endpoint": {BodySHA256: "baseline", LastSuccessfulAt: now},
		},
	}
	disabled := enabled
	disabled.Enabled = false
	snapshot := disableDiscoveryState(disabled, &state, now.Add(time.Minute))
	if snapshot.Enabled || state.Discovery.Enabled || !state.LastDiscoveryAt.IsZero() ||
		state.DiscoveryConfigFingerprint != discoveryConfigFingerprint(disabled) {
		t.Fatalf("disabled discovery state was not invalidated: %#v", state)
	}
	if state.DiscoverySiteContent["stable-endpoint"].BodySHA256 != "baseline" {
		t.Fatal("disabling discovery erased the bounded successful content baseline")
	}
	if !discoveryCollectionDue(enabled, &state, now.Add(2*time.Minute), false) {
		t.Fatal("re-enabling discovery reused the stale pre-disable snapshot")
	}
}

func TestExtendedSystemCollectionIsCached(t *testing.T) {
	now := time.Date(2026, 7, 30, 12, 0, 0, 0, time.UTC)
	state := AgentState{LastExtendedSystemAt: now}
	if extendedSystemCollectionDue(&state, now.Add(299*time.Second), false) {
		t.Fatal("extended system inventory became due before five minutes")
	}
	if !extendedSystemCollectionDue(&state, now.Add(300*time.Second), false) {
		t.Fatal("extended system inventory was not due after five minutes")
	}
	if !extendedSystemCollectionDue(&state, now.Add(time.Second), true) {
		t.Fatal("manual collection did not refresh extended system inventory")
	}
}

func TestLocalSubnetsFromInterfacesKeepsPrivateAssignments(t *testing.T) {
	interfaces := []NetworkInterfaceSnapshot{
		{Name: "eth0", Addresses: []InterfaceAddress{
			{IP: "10.42.1.61", Subnet: "10.42.1.0/24"},
			{IP: "203.0.113.54", Subnet: "203.0.113.0/24"},
		}},
		{Name: "docker0", Addresses: []InterfaceAddress{
			{IP: "172.17.0.1", Subnet: "172.17.0.0/16"},
		}},
	}
	got := localSubnetsFromInterfaces(interfaces)
	want := []string{"10.42.1.0/24", "172.17.0.0/16"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("local subnets = %#v; want %#v", got, want)
	}
}

func TestInferPathsMatchesInboundAndOutboundSocketOwner(t *testing.T) {
	cfg := testConfig(t)
	cfg.FlowFilter.Mode = "all"
	cfg.HostID = "proxy-1"
	cfg.HostName = "proxy-1"
	cfg.hostZone = "internal"
	cfg.PathInference = PathInferenceConfig{Enabled: boolPointer(true), MaxPathsPerSnapshot: 8}
	now := time.Date(2026, 7, 23, 10, 0, 0, 0, time.UTC)
	listeners := map[string]Listener{
		"tcp/443": {Protocol: "tcp", Port: 443, ProcessName: "nginx", PID: 42},
	}
	sockets := []SocketRow{
		{
			Protocol: "tcp", State: "ESTAB", LocalIP: "10.42.1.61", LocalPort: 443,
			RemoteIP: "198.51.100.45", RemotePort: 51000, ProcessName: "nginx", PID: 42, RxBPS: 9000,
		},
		{
			Protocol: "tcp", State: "ESTAB", LocalIP: "10.42.1.61", LocalPort: 51001,
			RemoteIP: "10.0.0.20", RemotePort: 8080, ProcessName: "nginx", PID: 42, TxBPS: 8000,
		},
		{
			Protocol: "tcp", State: "ESTAB", LocalIP: "10.42.1.61", LocalPort: 51002,
			RemoteIP: "10.0.0.30", RemotePort: 9000, ProcessName: "nginx", PID: 99,
		},
	}
	paths := inferPaths(cfg, sockets, listeners, nil, now)
	if len(paths) != 1 {
		t.Fatalf("got %d inferred paths, want 1: %#v", len(paths), paths)
	}
	for _, path := range paths {
		if path.SourceIP != "198.51.100.45" || path.ViaID != "proxy-1" || path.TargetIP != "10.0.0.20" {
			t.Fatalf("unexpected inferred path: %#v", path)
		}
		if path.MatchConfidence != "same_pid" || path.ProcessName != "nginx" || path.TxBPS != 8000 {
			t.Fatalf("unexpected path evidence: %#v", path)
		}
	}
}

func TestParseSystemAndDiskData(t *testing.T) {
	osRelease := parseKeyValueFile("NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\n")
	if osRelease["NAME"] != "Debian GNU/Linux" || osRelease["VERSION_ID"] != "12" {
		t.Fatalf("unexpected os-release values: %#v", osRelease)
	}
	memory := parseMemoryInfo("MemTotal:       1024 kB\nMemAvailable:    512 kB\n")
	if memory["MemTotal"] != 1024*1024 || memory["MemAvailable"] != 512*1024 {
		t.Fatalf("unexpected memory values: %#v", memory)
	}
	disks := parseDiskVolumes("Filesystem Type 1B-blocks Used Available Use% Mounted on\n/dev/sda1 ext4 1000 400 600 40% /\ntmpfs tmpfs 100 0 100 0% /run\n")
	if len(disks) != 1 || disks[0].MountPoint != "/" || disks[0].AvailableBytes != 600 {
		t.Fatalf("unexpected disk volumes: %#v", disks)
	}
}

func TestParseWindowsCollectionJSON(t *testing.T) {
	listeners, err := parseWindowsListenersJSON(`{"Protocol":"tcp","LocalAddress":"0.0.0.0","LocalPort":443,"OwningProcess":123,"ProcessName":"nginx"}`)
	if err != nil || len(listeners) != 1 || listeners[0].Protocol != "tcp" || listeners[0].Port != 443 || listeners[0].PID != 123 {
		t.Fatalf("unexpected Windows listeners: %#v, %v", listeners, err)
	}
	sockets, err := parseWindowsSocketsJSON(`[
  {"Protocol":"tcp","State":"Established","LocalAddress":"10.42.1.61","LocalPort":50123,"RemoteAddress":"203.0.113.54","RemotePort":443,"OwningProcess":123,"ProcessName":"powershell"},
  {"Protocol":"tcp","State":"Established","LocalAddress":"10.42.1.61","LocalPort":50124,"RemoteAddress":"::","RemotePort":443,"OwningProcess":123,"ProcessName":"ignored"}
]`)
	if err != nil || len(sockets) != 1 || sockets[0].RemoteIP != "203.0.113.54" || sockets[0].ProcessName != "powershell" {
		t.Fatalf("unexpected Windows sockets: %#v, %v", sockets, err)
	}
	system := parseWindowsSystemJSON("\ufeff{\"Caption\":\"Microsoft Windows Server 2022\",\"Version\":\"10.0.20348\",\"BuildNumber\":\"20348\",\"TotalVisibleMemorySize\":1024,\"FreePhysicalMemory\":512}", "amd64")
	if system.OSName != "Microsoft Windows Server 2022" || system.Kernel != "build 20348" || system.MemoryTotalBytes != 1024*1024 || system.MemoryAvailableBytes != 512*1024 {
		t.Fatalf("unexpected Windows system: %#v", system)
	}
	disks := parseWindowsDiskVolumesJSON(`{"DeviceID":"C:","FileSystem":"NTFS","Size":1000,"FreeSpace":400}`)
	if len(disks) != 1 || disks[0].MountPoint != `C:\` || disks[0].AvailableBytes != 400 {
		t.Fatalf("unexpected Windows disks: %#v", disks)
	}
}

func TestUpgradeChecksumHelpers(t *testing.T) {
	filename := "dnsnetscapeatlas_0.1.9_amd64.deb"
	checksum := strings.Repeat("a", 64)
	got, err := checksumForFile(checksum+"  "+filename+"\n", filename)
	if err != nil || got != checksum {
		t.Fatalf("checksumForFile = %q, %v", got, err)
	}
	if arch, err := debianArchitecture("arm64"); err != nil || arch != "arm64" {
		t.Fatalf("debianArchitecture = %q, %v", arch, err)
	}
	packageName, packageVersion, packageArch, err := parseDebPackageMetadata("Package: dnsnetscapeatlas\nVersion: 0.1.11\nArchitecture: amd64\n")
	if err != nil || packageName != "dnsnetscapeatlas" || packageVersion != "0.1.11" || packageArch != "amd64" {
		t.Fatalf("parseDebPackageMetadata = %q %q %q, %v", packageName, packageVersion, packageArch, err)
	}
	if installedVersion, ok := parseInstalledDebPackageVersion("install ok installed\n0.2.26\n"); !ok || installedVersion != "0.2.26" {
		t.Fatalf("parseInstalledDebPackageVersion = %q, %v", installedVersion, ok)
	}
	for _, test := range []struct {
		name             string
		packageVersion   string
		packageInstalled bool
		binaryVersion    string
		binaryInstalled  bool
		requiredFiles    bool
		force            bool
		want             bool
	}{
		{name: "healthy installation", packageVersion: "0.2.26", packageInstalled: true, binaryVersion: "0.2.26", binaryInstalled: true, requiredFiles: true, want: false},
		{name: "missing package", binaryVersion: "0.2.26", binaryInstalled: true, requiredFiles: true, want: true},
		{name: "missing binary", packageVersion: "0.2.26", packageInstalled: true, requiredFiles: true, want: true},
		{name: "missing required file", packageVersion: "0.2.26", packageInstalled: true, binaryVersion: "0.2.26", binaryInstalled: true, want: true},
		{name: "package mismatch", packageVersion: "0.2.25", packageInstalled: true, binaryVersion: "0.2.26", binaryInstalled: true, requiredFiles: true, want: true},
		{name: "binary mismatch", packageVersion: "0.2.26", packageInstalled: true, binaryVersion: "0.2.25", binaryInstalled: true, requiredFiles: true, want: true},
		{name: "forced reinstall", packageVersion: "0.2.26", packageInstalled: true, binaryVersion: "0.2.26", binaryInstalled: true, requiredFiles: true, force: true, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := upgradeInstallationRequired("0.2.26", test.packageVersion, test.packageInstalled, test.binaryVersion, test.binaryInstalled, test.requiredFiles, test.force)
			if got != test.want {
				t.Fatalf("upgradeInstallationRequired = %v, want %v", got, test.want)
			}
		})
	}
}

func TestUpgradeInstallationFileAndDpkgOptions(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "atlas-agent.json")
	unitPath := filepath.Join(directory, "dnsnetscapeatlas.service")
	if installationFilesPresent(configPath, unitPath) {
		t.Fatal("missing installation files were reported as present")
	}
	for _, path := range []string{configPath, unitPath} {
		if err := os.WriteFile(path, []byte("test\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if !installationFilesPresent(configPath, unitPath) {
		t.Fatal("regular installation files were not detected")
	}

	args := strings.Join(debianPackageInstallArgs("/tmp/atlas.deb"), " ")
	for _, required := range []string{
		"Dpkg::Options::=--force-confold",
		"Dpkg::Options::=--force-confmiss",
		"install -y --reinstall /tmp/atlas.deb",
	} {
		if !strings.Contains(args, required) {
			t.Fatalf("apt-get arguments %q do not contain %q", args, required)
		}
	}
}

func TestParseInstalledServiceState(t *testing.T) {
	state := parseInstalledServiceState("ActiveState=active\nSubState=running\nMainPID=4242\nInvocationID=abc123\n")
	if state.ActiveState != "active" || state.SubState != "running" || state.MainPID != 4242 || state.InvocationID != "abc123" {
		t.Fatalf("unexpected service state: %#v", state)
	}
}

func TestAgentStatePathFromInstalledConfig(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "atlas-agent.json")
	if err := os.WriteFile(configPath, []byte(`{"state_file":"var/atlas-state.json"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	statePath, err := agentStatePathFromConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(directory, "var", "atlas-state.json")
	if statePath != want {
		t.Fatalf("state path = %q, want %q", statePath, want)
	}
}

func TestReadAgentStateLockOwnerRejectsOversizedMetadata(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "atlas-state.json.lock")
	if err := os.WriteFile(lockPath, []byte(strings.Repeat("x", maxStateLockOwnerJSONBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if owner := readAgentStateLockOwner(lockPath); owner != nil {
		t.Fatalf("oversized lock metadata was accepted: %#v", owner)
	}
}

func TestReconcileInstalledServiceEnablesRestartsAndVerifiesLockOwner(t *testing.T) {
	directory := t.TempDir()
	statePath := filepath.Join(directory, "atlas-state.json")
	configPath := filepath.Join(directory, "atlas-agent.json")
	if err := os.WriteFile(configPath, []byte(fmt.Sprintf(`{"state_file":%q}`, statePath)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INVOCATION_ID", "test-invocation")
	stateLock, err := acquireAgentStateLock(statePath, "run", configPath)
	if err != nil {
		t.Fatal(err)
	}
	defer stateLock.Close()
	wantPID := os.Getpid()

	var calls []string
	runner := func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if len(args) > 0 && args[0] == "show" {
			return []byte(fmt.Sprintf(
				"ActiveState=active\nSubState=running\nMainPID=%d\nInvocationID=test-invocation\n",
				wantPID,
			)), nil
		}
		return nil, nil
	}
	state, err := reconcileInstalledService(context.Background(), version, configPath, runner)
	if err != nil {
		t.Fatal(err)
	}
	if state.MainPID != wantPID {
		t.Fatalf("verified PID = %d, want %d", state.MainPID, wantPID)
	}
	wantPrefix := []string{
		"systemctl daemon-reload",
		"systemctl enable " + installedServiceName,
		"systemctl restart " + installedServiceName,
		"systemctl is-enabled --quiet " + installedServiceName,
	}
	if len(calls) < len(wantPrefix)+2 {
		t.Fatalf("too few service calls: %#v", calls)
	}
	for index, want := range wantPrefix {
		if calls[index] != want {
			t.Fatalf("service call %d = %q, want %q", index, calls[index], want)
		}
	}
}

func TestReconcileInstalledServiceRejectsUnlockedOwnerMetadata(t *testing.T) {
	directory := t.TempDir()
	statePath := filepath.Join(directory, "atlas-state.json")
	configPath := filepath.Join(directory, "atlas-agent.json")
	if err := os.WriteFile(configPath, []byte(fmt.Sprintf(`{"state_file":%q}`, statePath)), 0o600); err != nil {
		t.Fatal(err)
	}
	owner := agentStateLockOwner{
		SchemaVersion: agentStateLockOwnerSchema,
		PID:           os.Getpid(),
		Operation:     "run",
		Version:       version,
		StartedAt:     time.Now().UTC(),
		StatePath:     statePath,
		InvocationID:  "unlocked-invocation",
	}
	lockFile, err := os.OpenFile(statePath+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAgentStateLockOwner(lockFile, owner); err != nil {
		_ = lockFile.Close()
		t.Fatal(err)
	}
	if err := lockFile.Close(); err != nil {
		t.Fatal(err)
	}

	runner := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "show" {
			return []byte(fmt.Sprintf(
				"ActiveState=active\nSubState=running\nMainPID=%d\nInvocationID=unlocked-invocation\n",
				os.Getpid(),
			)), nil
		}
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 650*time.Millisecond)
	defer cancel()
	if _, err := reconcileInstalledService(ctx, version, configPath, runner); err == nil {
		t.Fatal("matching metadata without an authoritative OS lock was accepted")
	}
}

func TestReconcileInstalledServiceRequiresConsecutiveChecksForSamePID(t *testing.T) {
	directory := t.TempDir()
	statePath := filepath.Join(directory, "atlas-state.json")
	configPath := filepath.Join(directory, "atlas-agent.json")
	if err := os.WriteFile(configPath, []byte(fmt.Sprintf(`{"state_file":%q}`, statePath)), 0o600); err != nil {
		t.Fatal(err)
	}
	stateLock, err := acquireAgentStateLock(statePath, "run", configPath)
	if err != nil {
		t.Fatal(err)
	}
	defer stateLock.Close()

	firstPID := os.Getpid() + 1000
	secondPID := os.Getpid() + 2000
	writeOwner := func(pid int, invocationID string) {
		t.Helper()
		if err := writeAgentStateLockOwner(stateLock.file, agentStateLockOwner{
			SchemaVersion: agentStateLockOwnerSchema,
			PID:           pid,
			Operation:     "run",
			Version:       version,
			StartedAt:     time.Now().UTC(),
			StatePath:     statePath,
			InvocationID:  invocationID,
		}); err != nil {
			t.Fatal(err)
		}
	}

	showCalls := 0
	runner := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) == 0 || args[0] != "show" {
			return nil, nil
		}
		showCalls++
		switch showCalls {
		case 1:
			writeOwner(firstPID, "first-invocation")
			return []byte(fmt.Sprintf("ActiveState=active\nSubState=running\nMainPID=%d\nInvocationID=first-invocation\n", firstPID)), nil
		case 2:
			return nil, errors.New("transient systemctl failure")
		default:
			writeOwner(secondPID, "second-invocation")
			return []byte(fmt.Sprintf("ActiveState=active\nSubState=running\nMainPID=%d\nInvocationID=second-invocation\n", secondPID)), nil
		}
	}
	state, err := reconcileInstalledService(context.Background(), version, configPath, runner)
	if err != nil {
		t.Fatal(err)
	}
	if state.MainPID != secondPID || showCalls != 4 {
		t.Fatalf("verification accepted unstable observations: state=%#v show_calls=%d", state, showCalls)
	}
}

func TestReconcileInstalledServiceRequiresStableInvocation(t *testing.T) {
	directory := t.TempDir()
	statePath := filepath.Join(directory, "atlas-state.json")
	configPath := filepath.Join(directory, "atlas-agent.json")
	if err := os.WriteFile(configPath, []byte(fmt.Sprintf(`{"state_file":%q}`, statePath)), 0o600); err != nil {
		t.Fatal(err)
	}
	stateLock, err := acquireAgentStateLock(statePath, "run", configPath)
	if err != nil {
		t.Fatal(err)
	}
	defer stateLock.Close()

	pid := os.Getpid()
	writeOwner := func(invocationID string) {
		t.Helper()
		if err := writeAgentStateLockOwner(stateLock.file, agentStateLockOwner{
			SchemaVersion: agentStateLockOwnerSchema,
			PID:           pid,
			Operation:     "run",
			Version:       version,
			StartedAt:     time.Now().UTC(),
			StatePath:     statePath,
			InvocationID:  invocationID,
		}); err != nil {
			t.Fatal(err)
		}
	}

	showCalls := 0
	runner := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) == 0 || args[0] != "show" {
			return nil, nil
		}
		showCalls++
		invocationID := "second-invocation"
		if showCalls == 1 {
			invocationID = "first-invocation"
		}
		writeOwner(invocationID)
		return []byte(fmt.Sprintf(
			"ActiveState=active\nSubState=running\nMainPID=%d\nInvocationID=%s\n",
			pid, invocationID,
		)), nil
	}
	state, err := reconcileInstalledService(context.Background(), version, configPath, runner)
	if err != nil {
		t.Fatal(err)
	}
	if state.MainPID != pid || state.InvocationID != "second-invocation" || showCalls != 3 {
		t.Fatalf("verification accepted an invocation transition: state=%#v show_calls=%d", state, showCalls)
	}
}

func TestGitHubDownloadsUseOptionalToken(t *testing.T) {
	var received []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = append(received, r.Header.Get("Authorization"))
		if r.Header.Get("User-Agent") != "DnsNetScapeAtlas/"+version {
			t.Fatalf("unexpected user agent %q", r.Header.Get("User-Agent"))
		}
		switch r.URL.Path {
		case "/release":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tag_name":"v0.1.10"}`))
		case "/asset":
			_, _ = w.Write([]byte("package"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	ctx := context.Background()
	var release githubRelease
	if err := getJSON(ctx, server.Client(), server.URL+"/release", &release, "private-token"); err != nil {
		t.Fatal(err)
	}
	data, err := downloadBytes(ctx, server.Client(), server.URL+"/asset", 64, "private-token")
	if err != nil || string(data) != "package" {
		t.Fatalf("downloadBytes = %q, %v", data, err)
	}
	if strings.Join(received, ",") != "Bearer private-token,Bearer private-token" {
		t.Fatalf("unexpected authorization headers: %#v", received)
	}
}

func TestDeduplicateListenersUsesLogicalIdentity(t *testing.T) {
	listeners := deduplicateListeners([]Listener{
		{Protocol: "tcp", BindIP: "0.0.0.0", Port: 22, ProcessName: "sshd", PID: 200},
		{Protocol: "tcp", BindIP: "0.0.0.0", Port: 22, ProcessName: "sshd", PID: 100},
		{Protocol: "tcp", BindIP: "0.0.0.0", Port: 80, ProcessName: "apache2", PID: 300},
	})
	if len(listeners) != 2 {
		t.Fatalf("got %d logical listeners, want 2: %#v", len(listeners), listeners)
	}
	if listeners[0].Port != 22 || listeners[0].PID != 100 {
		t.Fatalf("unexpected retained listener: %#v", listeners[0])
	}
}

func TestPushPrometheusMetricsUsesLoggerContract(t *testing.T) {
	var gotMethod, gotService, gotContentType, gotAuthorization, gotBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotService = r.URL.Query().Get("service")
		gotContentType = r.Header.Get("Content-Type")
		gotAuthorization = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
		_, _ = w.Write([]byte("up 1\n"))
	}))
	defer server.Close()

	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	cfg := CompiledConfig{Config: Config{
		MetricsURL: server.URL + "/push-metrics?existing=1", MetricsService: "dnsnetscapeatlas-host-a",
		MetricsAuthToken: "secret", RequestTimeoutSecs: 2,
	}}
	snapshot := Snapshot{
		Host: HostSnapshot{
			ID: "host-a", Name: "host-a", Zone: "internal", IPs: []string{"10.42.1.10"},
			Interfaces: []NetworkInterfaceSnapshot{{
				Name: "eth0", MACAddress: "00:11:22:33:44:55", MTU: 1500, Flags: "up",
				Addresses: []InterfaceAddress{{
					IP: "10.42.1.10", CIDR: "10.42.1.10/24", Subnet: "10.42.1.0/24", Zone: "internal",
				}},
			}},
			System: SystemSnapshot{
				OSName: "Debian GNU/Linux", OSVersion: "12", Kernel: "6.1.0", Architecture: "amd64",
				MemoryTotalBytes: 8_000_000_000, MemoryAvailableBytes: 4_000_000_000,
			},
			Extended: ExtendedSystemSnapshot{
				CPUModel: "Example CPU", LogicalCPUs: 4, UptimeSeconds: 123.5,
				Load1: float64Pointer(0.25), Load5: float64Pointer(0.5), Load15: float64Pointer(0.75),
				VirtualizationHint: "kvm",
				Interfaces:         []InterfaceLinkSnapshot{{Interface: "eth0", LinkState: "up", SpeedBPS: 1_000_000_000}},
			},
			Disks: []DiskVolume{{
				Device: "/dev/sda1", Filesystem: "ext4", MountPoint: "/", TotalBytes: 1000, AvailableBytes: 600,
			}},
		},
		Gateways: []GatewayObservation{{
			IP: "10.42.1.1", Name: "10.42.1.1", Zone: "internal", Subnet: "10.42.1.0/24",
			Interface: "eth0", DestinationSubnet: "0.0.0.0/0", RouteMetric: 100,
		}},
		Listeners: []Listener{
			{Protocol: "tcp", BindIP: "0.0.0.0", Port: 443, ProcessName: "nginx", PID: 123},
			{Protocol: "tcp", BindIP: "0.0.0.0", Port: 443, ProcessName: "nginx", PID: 456},
		},
		Flows: []FlowRecord{{
			SourceID: "host-a", SourceName: "host-a", SourceIP: "10.42.1.10", SourceZone: "internal", SourceSubnet: "10.42.1.0/24",
			TargetID: "public", TargetName: "public", TargetIP: "203.0.113.54", TargetZone: "external",
			Protocol: "tcp", TargetPort: 443, SourceProcess: "curl", TargetProcess: "nginx",
			ActiveConnections: 2, TxBPS: 8000, RxBPS: 16000, PeakTxBPS: 12000, PeakRxBPS: 20000, Observations: 4,
		}},
		InferredPaths: []InferredPathRecord{{
			PathID: "abc123", SourceID: "public", SourceName: "public", SourceIP: "203.0.113.54", SourceZone: "external",
			ViaID: "host-a", ViaName: "host-a", ViaIngressIP: "10.42.1.10", ViaEgressIP: "10.42.1.10", ViaZone: "internal", ViaSubnet: "10.42.1.0/24",
			TargetID: "db", TargetName: "db", TargetIP: "10.42.1.20", TargetZone: "internal", TargetSubnet: "10.42.1.0/24",
			ProcessName: "nginx", MatchConfidence: "same_pid", IngressProtocol: "tcp", IngressPort: 443,
			EgressProtocol: "tcp", EgressPort: 5432, ActiveConnections: 1, TxBPS: 4000, Observations: 2,
		}},
		Observed: now,
	}
	if err := pushPrometheusMetrics(cfg, snapshot); err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPost || gotService != "dnsnetscapeatlas-host-a" {
		t.Fatalf("request = %s service=%q", gotMethod, gotService)
	}
	if gotContentType != "text/plain; version=0.0.4; charset=utf-8" || gotAuthorization != "Bearer secret" {
		t.Fatalf("headers = content-type %q authorization %q", gotContentType, gotAuthorization)
	}
	for _, fragment := range []string{
		`dnsnetscapeatlas_agent_info{host="host-a",host_id="host-a",host_name="host-a",zone="internal"} 1`,
		`dnsnetscapeatlas_host_ip_info{cidr="10.42.1.10/24",company_public="false",host="host-a",host_name="host-a",interface="eth0",ip="10.42.1.10",subnet="10.42.1.0/24",zone="internal"} 1`,
		`dnsnetscapeatlas_gateway_info{destination_subnet="0.0.0.0/0",gateway_host="10.42.1.1",gateway_interface="eth0",gateway_ip="10.42.1.1",gateway_subnet="10.42.1.0/24",gateway_zone="internal",observer="host-a",observer_name="host-a",route_metric="100"} 1`,
		`dnsnetscapeatlas_host_system_info{architecture="amd64",host="host-a",host_name="host-a",kernel="6.1.0",os_name="Debian GNU/Linux",os_version="12"} 1`,
		`dnsnetscapeatlas_host_memory_total_bytes{host="host-a",host_name="host-a"} 8000000000`,
		`dnsnetscapeatlas_host_hardware_info{container="",cpu_model="Example CPU",host="host-a",host_name="host-a",virtualization="kvm"} 1`,
		`dnsnetscapeatlas_host_logical_cpus{host="host-a",host_name="host-a"} 4`,
		`dnsnetscapeatlas_host_uptime_seconds{host="host-a",host_name="host-a"} 123.5`,
		`dnsnetscapeatlas_network_interface_speed_bits_per_second{host="host-a",host_name="host-a",interface="eth0",link_state="up"} 1000000000`,
		`dnsnetscapeatlas_host_disk_total_bytes{device="/dev/sda1",filesystem="ext4",host="host-a",host_name="host-a",mount_point="/"} 1000`,
		`dnsnetscapeatlas_listener_info{bind_ip="0.0.0.0",host="host-a",host_name="host-a",port="443",process="nginx",protocol="tcp"} 1`,
		`source_company_public="false"`, `source_local="false"`, `source_process="curl"`, `source_subnet="10.42.1.0/24"`, `target_company_public="false"`, `target_ip="203.0.113.54"`, `target_local="false"`,
		`dnsnetscapeatlas_flow_transmit_bits_per_second`,
		`dnsnetscapeatlas_inferred_path_active_connections`,
		`path_id="abc123"`,
	} {
		if !strings.Contains(gotBody, fragment) {
			t.Fatalf("metrics body does not contain %q:\n%s", fragment, gotBody)
		}
	}
	if strings.Contains(gotBody, "pid=") || !strings.HasSuffix(gotBody, "\n") {
		t.Fatalf("invalid Prometheus body:\n%s", gotBody)
	}
	listenerSample := `dnsnetscapeatlas_listener_info{bind_ip="0.0.0.0",host="host-a",host_name="host-a",port="443",process="nginx",protocol="tcp"} 1`
	if strings.Count(gotBody, listenerSample) != 1 || !strings.Contains(gotBody, `dnsnetscapeatlas_listeners{host="host-a",host_name="host-a"} 1`) {
		t.Fatalf("duplicate logical listener metrics:\n%s", gotBody)
	}
}

func TestPrometheusDiscoveryMetricsDescribeSplitDNSAndVantage(t *testing.T) {
	now := time.Date(2026, 7, 30, 12, 0, 0, 0, time.UTC)
	snapshot := Snapshot{
		Host: HostSnapshot{ID: "pc@10.42.1.50", Name: "pc", Zone: "internal"},
		Discovery: DiscoverySnapshot{
			Enabled: true, Vantage: "corp-pc", ObservedAt: now,
			TargetCatalog: TargetCatalogObservation{
				Enabled: true, Up: true, Targets: 42, LimitReached: true,
				Error: "target catalog target limit reached", ObservedAt: now,
			},
			Jobs: []DiscoveryJobObservation{
				{Kind: "dns", Scheduled: 8, Limit: 512},
				{Kind: "site", Scheduled: 512, Limit: 512, LimitReached: true},
				{Kind: "tcp", Scheduled: 3, Limit: 1024},
			},
			DNS: []DNSObservation{{
				Name: "portal.example.test", Resolver: "corp-dns", ResolverAddress: "192.168.100.23:53",
				CNAME: "proxy.example.test", A: []string{"10.42.1.61"}, ObservedAt: now,
			}},
			Sites: []SiteObservation{{
				Target: "portal", TargetSource: "prometheus_vhost_catalog",
				Vantage: "corp-pc", Resolver: "corp-dns", ResolverAddress: "192.168.100.23:53",
				URL: "https://portal.example.test/", Host: "portal.example.test", ResolvedIP: "10.42.1.61",
				StatusCode: 200, Reachable: true, LatencyMillis: 25, Title: "Portal",
				BodySHA256: "abc123", Headers: map[string]string{"Content-Type": "text/html", "Server": "nginx"},
				Technologies: []string{"nginx"}, TLS: &TLSObservation{
					Subject: "CN=portal.example.test", Issuer: "CN=Example CA", Version: "TLS 1.3",
					Verified: true, NotAfter: now.Add(90 * 24 * time.Hour),
				}, ObservedAt: now,
			}},
			VHosts: []VHostObservation{{
				Server: "nginx", ConfigPath: "/etc/nginx/sites-enabled/portal.conf",
				Names: []string{"portal.example.test"}, Listen: []string{"443 ssl"},
				Upstreams: []string{"http://10.42.1.70:8080"}, TLS: true,
			}},
			TCPProbes: []TCPProbeObservation{{
				Target: "portal-db", Vantage: "corp-pc", Host: "db.example.test", Port: 5432,
				ResolvedIP: "10.42.1.80", Resolver: "corp-dns", ResolverAddress: "192.168.100.23:53",
				Error: "dial tcp 10.42.1.80:5432: connection refused", ObservedAt: now,
			}},
			Applications: []ApplicationObservation{{
				ProcessName: "nginx", SystemdUnit: "nginx.service", Protocol: "tcp",
				BindIP: "0.0.0.0", Port: 443, VHosts: []string{"portal.example.test"},
			}},
		},
		Observed: now,
	}
	body := prometheusMetrics(snapshot)
	for _, fragment := range []string{
		`dnsnetscapeatlas_discovery_enabled{host="pc@10.42.1.50",host_name="pc",observer="pc@10.42.1.50",vantage="corp-pc"} 1`,
		`dnsnetscapeatlas_target_catalog_info`,
		`error_class="limit_reached"`,
		`dnsnetscapeatlas_target_catalog_up{host="pc@10.42.1.50",observer="pc@10.42.1.50",vantage="corp-pc"} 1`,
		`dnsnetscapeatlas_target_catalog_targets{host="pc@10.42.1.50",observer="pc@10.42.1.50",vantage="corp-pc"} 42`,
		`dnsnetscapeatlas_target_catalog_limit_reached{host="pc@10.42.1.50",observer="pc@10.42.1.50",vantage="corp-pc"} 1`,
		`dnsnetscapeatlas_discovery_jobs_scheduled{host="pc@10.42.1.50",kind="site",observer="pc@10.42.1.50",vantage="corp-pc"} 512`,
		`dnsnetscapeatlas_discovery_job_limit{host="pc@10.42.1.50",kind="site",observer="pc@10.42.1.50",vantage="corp-pc"} 512`,
		`dnsnetscapeatlas_discovery_job_limit_reached{host="pc@10.42.1.50",kind="site",observer="pc@10.42.1.50",vantage="corp-pc"} 1`,
		`dnsnetscapeatlas_dns_answer_info`,
		`domain="portal.example.test"`,
		`record_type="A"`,
		`resolved_ip="10.42.1.61"`,
		`resolver_address="192.168.100.23:53"`,
		`dnsnetscapeatlas_site_probe_reachable`,
		`dnsnetscapeatlas_site_probe_success`,
		`site="portal"`,
		`target_source="prometheus_vhost_catalog"`,
		`tls_subject="CN=portal.example.test"`,
		`dnsnetscapeatlas_site_tls_valid`,
		`dnsnetscapeatlas_vhost_info`,
		`backend="http://10.42.1.70:8080"`,
		`dnsnetscapeatlas_tcp_probe_success`,
		`error_class="connection_refused"`,
		`dnsnetscapeatlas_application_service_info`,
		`unit="nginx.service"`,
	} {
		if !strings.Contains(body, fragment) {
			t.Fatalf("discovery metrics do not contain %q:\n%s", fragment, body)
		}
	}
	if strings.Contains(body, "dial tcp") {
		t.Fatalf("raw discovery error leaked into metrics:\n%s", body)
	}
	for _, metricName := range []string{
		"dnsnetscapeatlas_discovery_jobs_scheduled",
		"dnsnetscapeatlas_discovery_job_limit",
		"dnsnetscapeatlas_discovery_job_limit_reached",
		"dnsnetscapeatlas_target_catalog_enabled",
		"dnsnetscapeatlas_target_catalog_up",
		"dnsnetscapeatlas_target_catalog_targets",
		"dnsnetscapeatlas_target_catalog_limit_reached",
		"dnsnetscapeatlas_site_probe_reachable",
		"dnsnetscapeatlas_site_probe_success",
		"dnsnetscapeatlas_site_http_status_code",
		"dnsnetscapeatlas_site_duration_milliseconds",
		"dnsnetscapeatlas_site_tls_valid",
		"dnsnetscapeatlas_site_tls_not_after_timestamp_seconds",
	} {
		line := metricSampleLine(body, metricName)
		for _, dynamicLabel := range []string{"host_name=", "content_sha256=", "title=", "technologies=", "tls_subject=", "error_class="} {
			if strings.Contains(line, dynamicLabel) {
				t.Fatalf("%s retained high-churn label %q:\n%s", metricName, dynamicLabel, line)
			}
		}
	}
}

func TestDiscoveryMetricErrorClassesAreBounded(t *testing.T) {
	tests := map[string]string{
		"DNS response code 3":                       "dns_not_found",
		"dial tcp 10.0.0.8:443: connection refused": "connection_refused",
		"context deadline exceeded":                 "timeout",
		"x509: certificate has expired":             "tls_error",
		"target catalog returned HTTP 403":          "authentication",
		"target catalog target limit reached":       "limit_reached",
		"unexpected implementation detail":          "other",
	}
	for message, want := range tests {
		if got := discoveryMetricErrorClass(message); got != want {
			t.Fatalf("error class for %q = %q, want %q", message, got, want)
		}
	}
}

func TestPushPrometheusMetricsSummarizesHTMLError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>Not &amp; Found</title><style>large-css-body</style></head></html>`))
	}))
	defer server.Close()

	cfg := CompiledConfig{Config: Config{
		MetricsURL:     server.URL + "/push-metrics?token=do-not-log",
		MetricsService: "dnsnetscapeatlas-host-a", RequestTimeoutSecs: 2,
	}}
	err := pushPrometheusMetrics(cfg, Snapshot{})
	if err == nil {
		t.Fatal("expected metrics push error")
	}
	message := err.Error()
	if !strings.Contains(message, server.URL+"/push-metrics returned 404 Not Found: Not & Found") {
		t.Fatalf("unexpected error: %s", message)
	}
	if strings.Contains(message, "do-not-log") || strings.Contains(message, "large-css-body") {
		t.Fatalf("error leaked query or HTML body: %s", message)
	}
}

func TestHTTPErrorSummaryCompactsAndTruncatesPlainText(t *testing.T) {
	got := httpErrorSummary(strings.NewReader("failure\n\t" + strings.Repeat("x", 400)))
	if strings.ContainsAny(got, "\n\t") || len([]rune(got)) != 303 || !strings.HasSuffix(got, "...") {
		t.Fatalf("unexpected summary: %q", got)
	}
}

func testConfig(t *testing.T) CompiledConfig {
	t.Helper()
	cfg := CompiledConfig{
		Config: Config{
			HostID: "hosting-1", HostName: "hosting-1", Zone: "external",
			FlowFilter: FlowFilterConfig{Mode: "peer"},
		},
		knownByIP: map[string]KnownHost{
			"198.51.100.45": {ID: "office-nat", Name: "office-nat", Zone: "external", IPs: []string{"198.51.100.45"}},
		},
	}
	named, err := parseNamedCIDR("office", "198.51.100.45/32")
	if err != nil {
		t.Fatal(err)
	}
	cfg.includeNets = []NamedNet{named}
	private, err := parseNamedCIDR("internal", "10.42.1.0/24")
	if err != nil {
		t.Fatal(err)
	}
	cfg.localNets = []NamedNet{private}
	return cfg
}

func boolPointer(value bool) *bool {
	return &value
}

type fakeAddressResolver struct {
	mu    sync.Mutex
	names map[string][]string
	calls map[string]int
}

func (r *fakeAddressResolver) LookupAddr(_ context.Context, ip string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.calls == nil {
		r.calls = map[string]int{}
	}
	r.calls[ip]++
	return append([]string(nil), r.names[ip]...), nil
}

func (r *fakeAddressResolver) callCount(ip string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[ip]
}
