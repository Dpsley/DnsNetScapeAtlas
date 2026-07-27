package main

import (
	"context"
	"io"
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
	if cfg.HostID != want || cfg.HostName != want {
		t.Fatalf("auto hostname = id %q name %q; want %q", cfg.HostID, cfg.HostName, want)
	}
	if cfg.ReverseDNS.Enabled == nil || !*cfg.ReverseDNS.Enabled || cfg.ReverseDNS.TimeoutMilliseconds != defaultReverseDNSTimeoutMilliseconds {
		t.Fatalf("unexpected reverse DNS defaults: %#v", cfg.ReverseDNS)
	}
	if cfg.MetricsIntervalSec != minAutomaticMetricsIntervalSeconds ||
		cfg.MetricsJitterMinutes != defaultMetricsJitterMinutes {
		t.Fatalf("unsafe automatic metrics defaults: %#v", cfg.Config)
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

func TestAutomaticMetricsScheduleUsesStableMinuteAndHourlyMinimum(t *testing.T) {
	cfg := CompiledConfig{Config: Config{
		HostID: "agent-42", MetricsIntervalSec: 30, MetricsJitterMinutes: 60,
	}}
	now := time.Date(2026, 7, 27, 12, 17, 30, 0, time.UTC)
	first := initialAutomaticMetricsPush(now, cfg)
	again := initialAutomaticMetricsPush(now, cfg)
	if !first.Equal(again) || !first.After(now) || first.Second() != 0 {
		t.Fatalf("unstable initial metrics slot: %s and %s", first, again)
	}
	if first.Sub(now) > time.Hour {
		t.Fatalf("initial metrics slot %s is outside the next hourly window", first)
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
		t.Fatal("automatic metrics were allowed more often than hourly")
	}
	state.NextAutomaticMetricsAttempt = first.Add(time.Hour)
	if !automaticMetricsPushDue(first.Add(time.Hour), state, cfg) {
		t.Fatal("automatic metrics were not allowed after one hour")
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
		`dnsnetscapeatlas_agent_info{host="host-a",host_id="host-a",zone="internal"} 1`,
		`dnsnetscapeatlas_host_ip_info{cidr="10.42.1.10/24",company_public="false",host="host-a",interface="eth0",ip="10.42.1.10",subnet="10.42.1.0/24",zone="internal"} 1`,
		`dnsnetscapeatlas_gateway_info{destination_subnet="0.0.0.0/0",gateway_host="10.42.1.1",gateway_interface="eth0",gateway_ip="10.42.1.1",gateway_subnet="10.42.1.0/24",gateway_zone="internal",observer="host-a",route_metric="100"} 1`,
		`dnsnetscapeatlas_host_system_info{architecture="amd64",host="host-a",kernel="6.1.0",os_name="Debian GNU/Linux",os_version="12"} 1`,
		`dnsnetscapeatlas_host_memory_total_bytes{host="host-a"} 8000000000`,
		`dnsnetscapeatlas_host_disk_total_bytes{device="/dev/sda1",filesystem="ext4",host="host-a",mount_point="/"} 1000`,
		`dnsnetscapeatlas_listener_info{bind_ip="0.0.0.0",host="host-a",port="443",process="nginx",protocol="tcp"} 1`,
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
	listenerSample := `dnsnetscapeatlas_listener_info{bind_ip="0.0.0.0",host="host-a",port="443",process="nginx",protocol="tcp"} 1`
	if strings.Count(gotBody, listenerSample) != 1 || !strings.Contains(gotBody, `dnsnetscapeatlas_listeners{host="host-a"} 1`) {
		t.Fatalf("duplicate logical listener metrics:\n%s", gotBody)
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
