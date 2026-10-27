package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateTcpIdleTimeoutMs(t *testing.T) {
	baseCfg := func(timeout int) *ServerConfig {
		return &ServerConfig{
			Port:             53,
			FallbackDns:      "1.1.1.1",
			TcpIdleTimeoutMs: timeout,
			Hosts:            map[string]HostConfig{},
		}
	}

	// 0 should be valid (unlimited)
	cfg0 := baseCfg(0)
	if err := ValidateServerConfig(cfg0); err != nil {
		t.Errorf("expected 0 to be valid (unlimited), got error: %v", err)
	}

	// -1 should be valid (unlimited) and normalized to 0
	cfgNeg1 := baseCfg(-1)
	if err := ValidateServerConfig(cfgNeg1); err != nil {
		t.Errorf("expected -1 to be valid (unlimited), got error: %v", err)
	}
	if cfgNeg1.TcpIdleTimeoutMs != 0 {
		t.Errorf("expected -1 to be normalized to 0, got: %d", cfgNeg1.TcpIdleTimeoutMs)
	}

	// Valid positive timeout (>= 1000)
	cfgValid := baseCfg(15000)
	if err := ValidateServerConfig(cfgValid); err != nil {
		t.Errorf("expected 15000 to be valid, got error: %v", err)
	}

	// Invalid negative timeout (< -1)
	cfgInvalidNeg := baseCfg(-2)
	if err := ValidateServerConfig(cfgInvalidNeg); err == nil {
		t.Errorf("expected error for -2, got nil")
	}

	// Invalid positive timeout (< 1000)
	cfgInvalidSmall := baseCfg(500)
	if err := ValidateServerConfig(cfgInvalidSmall); err == nil {
		t.Errorf("expected error for 500, got nil")
	}
}

func TestValidateSecurityConstraints(t *testing.T) {
	// 1. IsPrivateOrLoopbackIP & IsLoopbackOrMetadataIP checks
	loopbackIps := []string{"127.0.0.1", "127.0.0.2", "127.10.20.30", "::1", "169.254.169.254", "0.0.0.0"}
	for _, ip := range loopbackIps {
		if !IsLoopbackOrMetadataIP(ip) {
			t.Errorf("expected %s to be recognized as loopback or metadata IP", ip)
		}
		if !IsPrivateOrLoopbackIP(ip) {
			t.Errorf("expected %s to be recognized as private or loopback IP", ip)
		}
	}

	privateIps := []string{"10.0.0.1", "172.16.0.5", "192.168.1.1", "fc00::1", "fe80::1"}
	for _, ip := range privateIps {
		if !IsPrivateOrLoopbackIP(ip) {
			t.Errorf("expected %s to be recognized as private or loopback IP", ip)
		}
	}

	publicIps := []string{"8.8.8.8", "1.1.1.1", "142.250.190.46", "2606:4700::6810:84e5"}
	for _, ip := range publicIps {
		if IsLoopbackOrMetadataIP(ip) {
			t.Errorf("expected public IP %s to NOT be loopback or metadata", ip)
		}
		if IsPrivateOrLoopbackIP(ip) {
			t.Errorf("expected public IP %s to NOT be private or loopback", ip)
		}
	}

	// 2. ValidateHttpProxy rejecting loopback / metadata
	badHttpProxies := []string{
		"http://127.0.0.1:8080",
		"http://localhost:8080",
		"http://169.254.169.254/latest/meta-data",
	}
	for _, upstream := range badHttpProxies {
		hp := &HttpProxyConfig{
			Enabled:  true,
			Upstream: upstream,
		}
		if err := ValidateHttpProxy(hp); err == nil {
			t.Errorf("expected error for dangerous upstream %s, got nil", upstream)
		}
	}

	// 3. ValidateTlsProxy rejecting loopback / metadata target IP
	badTlsIps := []string{"127.0.0.1", "169.254.169.254", "0.0.0.0"}
	for _, target := range badTlsIps {
		tp := &TlsProxyConfig{
			TargetIp: target,
		}
		if err := ValidateTlsProxy(tp); err == nil {
			t.Errorf("expected error for dangerous TLS proxy target IP %s, got nil", target)
		}
	}

	// 4. ValidateServerConfig rejecting private/loopback FallbackDns
	cfgBadDns := &ServerConfig{
		Port:        53,
		FallbackDns: "127.0.0.1",
		Hosts:       map[string]HostConfig{},
	}
	if err := ValidateServerConfig(cfgBadDns); err == nil {
		t.Error("expected error for FallbackDns=127.0.0.1, got nil")
	}

	// 5. ValidateServerConfig rejecting loopback upstream proxies
	cfgBadProxy := &ServerConfig{
		Port:              53,
		FallbackDns:       "1.1.1.1",
		UpstreamHttpProxy: "http://127.0.0.1:8080",
		Hosts:             map[string]HostConfig{},
	}
	if err := ValidateServerConfig(cfgBadProxy); err == nil {
		t.Error("expected error for UpstreamHttpProxy=127.0.0.1, got nil")
	}
}

func TestConfigJsonFileValidation(t *testing.T) {
	configPath := filepath.Join("..", "..", "config", "config.json")
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", configPath, err)
	}

	cfg, err := ParseServerConfig(data)
	if err != nil {
		t.Fatalf("failed to parse %s: %v", configPath, err)
	}

	if cfg == nil {
		t.Fatalf("expected non-nil config from %s", configPath)
	}
}

func TestGetEffectiveConfigClientLayering(t *testing.T) {
	globalCfg := &ServerConfig{
		Port:        53,
		FallbackDns: "1.1.1.1",
		Firewall: &FirewallConfig{
			DefaultPolicy:    "deny",
			AllowlistDomains: []string{"global-allow.com"},
			BlocklistIps:     []string{"10.0.0.99"},
		},
		Hosts: map[string]HostConfig{
			"global.loop": {
				Records: []DnsRecord{{Type: "A", Address: "1.2.3.4"}},
				HttpProxy: &HttpProxyConfig{
					Enabled:  true,
					Upstream: "http://upstream.global:80",
					Headers:  map[string]string{"X-Global": "true"},
				},
			},
		},
		Clients: map[string]ClientConfig{
			"172.20.0.100": {
				Name: "client-alpha",
				IP:   "172.20.0.100",
				Headers: map[string]string{
					"X-Client-Id": "alpha-client",
				},
				Firewall: &FirewallConfig{
					AllowlistDomains: []string{"alpha-specific.com"},
					BlocklistIps:     []string{"172.21.0.200"},
				},
				Hosts: map[string]HostConfig{
					"alpha-private.loop": {
						Records: []DnsRecord{{Type: "A", Address: "10.10.10.10"}},
					},
					"global.loop": {
						HttpProxy: &HttpProxyConfig{
							Headers: map[string]string{"X-Alpha-Override": "yes"},
						},
					},
				},
			},
			"192.168.1.0/24": {
				Name: "subnet-clients",
				Headers: map[string]string{
					"X-Subnet": "192-168-1",
				},
			},
		},
	}

	// 1. Unmatched client IP -> returns global base unchanged ("if no config take global")
	effUnmatched := GetEffectiveConfig(globalCfg, "10.50.0.1")
	if effUnmatched != globalCfg {
		t.Errorf("expected unmatched client to return global base pointer directly")
	}
	if len(effUnmatched.ClientHeaders) != 0 {
		t.Errorf("expected no client headers for unmatched client")
	}

	// 2. Matched client by exact IP (172.20.0.100)
	effAlpha := GetEffectiveConfig(globalCfg, "172.20.0.100")
	if effAlpha == globalCfg {
		t.Errorf("expected matched client to return a new layered effective config")
	}
	if effAlpha.ClientHeaders["X-Client-Id"] != "alpha-client" {
		t.Errorf("expected X-Client-Id: alpha-client, got: %v", effAlpha.ClientHeaders)
	}

	// Check added host
	if _, ok := effAlpha.Hosts["alpha-private.loop"]; !ok {
		t.Errorf("expected alpha-private.loop host to be present in effective config")
	}
	// Verify global host was not deleted
	if _, ok := effAlpha.Hosts["global.loop"]; !ok {
		t.Errorf("expected global.loop host to still be present in effective config")
	}

	// Check firewall merged
	hasGlobalAllow := false
	hasAlphaAllow := false
	for _, d := range effAlpha.Firewall.AllowlistDomains {
		if d == "global-allow.com" {
			hasGlobalAllow = true
		}
		if d == "alpha-specific.com" {
			hasAlphaAllow = true
		}
	}
	if !hasGlobalAllow || !hasAlphaAllow {
		t.Errorf("expected merged allowlist domains, got: %v", effAlpha.Firewall.AllowlistDomains)
	}

	// Check blocklist IPs merged
	hasGlobalBlock := false
	hasAlphaBlock := false
	for _, ip := range effAlpha.Firewall.BlocklistIps {
		if ip == "10.0.0.99" {
			hasGlobalBlock = true
		}
		if ip == "172.21.0.200" {
			hasAlphaBlock = true
		}
	}
	if !hasGlobalBlock || !hasAlphaBlock {
		t.Errorf("expected merged blocklist IPs, got: %v", effAlpha.Firewall.BlocklistIps)
	}

	// 3. Matched client by CIDR subnet (192.168.1.42 -> 192.168.1.0/24)
	effSubnet := GetEffectiveConfig(globalCfg, "192.168.1.42")
	if effSubnet.ClientHeaders["X-Subnet"] != "192-168-1" {
		t.Errorf("expected CIDR match to inject X-Subnet, got: %v", effSubnet.ClientHeaders)
	}
}

func TestLoadClientConfigFilesFromDisk(t *testing.T) {
	configPath := filepath.Join("..", "..", "config", "config.json")
	cfg := &ServerConfig{
		Port:  53,
		Hosts: map[string]HostConfig{},
	}

	err := LoadClientConfigFiles(configPath, cfg)
	if err != nil {
		t.Fatalf("LoadClientConfigFiles returned error: %v", err)
	}

	if len(cfg.Clients) < 2 {
		t.Errorf("expected at least 2 loaded client configs from disk, got %d", len(cfg.Clients))
	}

	if c1, ok := cfg.Clients["172.20.0.100"]; !ok {
		t.Errorf("expected client 172.20.0.100 to be loaded from disk")
	} else if c1.Name != "sandbox-client-alpha" {
		t.Errorf("expected client 1 name sandbox-client-alpha, got: %s", c1.Name)
	}

	if c2, ok := cfg.Clients["172.20.0.101"]; !ok {
		t.Errorf("expected client 172.20.0.101 to be loaded from disk")
	} else if c2.Name != "sandbox-client-beta" {
		t.Errorf("expected client 2 name sandbox-client-beta, got: %s", c2.Name)
	}
}

func TestConfigDeduplication(t *testing.T) {
	cfg := &ServerConfig{
		Port: 53,
		Firewall: &FirewallConfig{
			DefaultPolicy:    "deny",
			AllowlistDomains: []string{"example.com", "api.example.com", "example.com", "  example.com  "},
			BlocklistDomains: []string{"bad.com", "bad.com"},
			AllowlistIps:     []string{"172.21.0.100", "172.21.0.100"},
			BlocklistIps:     []string{"100.100.100.200", "100.100.100.200"},
			AllowlistRanges:  []string{"0.0.0.0/0", "0.0.0.0/0"},
			BlocklistRanges:  []string{"10.0.0.0/8", "10.0.0.0/8"},
		},
		Hosts: map[string]HostConfig{
			"dedup-test.loop": {
				Records: []DnsRecord{
					{Type: "A", Address: "10.0.0.1"},
					{Type: "A", Address: "10.0.0.1"},
					{Type: "AAAA", Address: "2001:db8::1"},
					{Type: "TXT", Data: []string{"test-token"}},
					{Type: "TXT", Data: []string{"test-token"}},
				},
			},
		},
	}

	if err := ValidateServerConfig(cfg); err != nil {
		t.Fatalf("ValidateServerConfig failed: %v", err)
	}

	// Verify firewall slices deduplicated
	if len(cfg.Firewall.AllowlistDomains) != 2 {
		t.Errorf("expected 2 unique allowlist domains, got %d: %v", len(cfg.Firewall.AllowlistDomains), cfg.Firewall.AllowlistDomains)
	}
	if len(cfg.Firewall.BlocklistDomains) != 1 {
		t.Errorf("expected 1 unique blocklist domain, got %d", len(cfg.Firewall.BlocklistDomains))
	}
	if len(cfg.Firewall.AllowlistIps) != 1 {
		t.Errorf("expected 1 unique allowlist IP, got %d", len(cfg.Firewall.AllowlistIps))
	}
	if len(cfg.Firewall.BlocklistIps) != 1 {
		t.Errorf("expected 1 unique blocklist IP, got %d", len(cfg.Firewall.BlocklistIps))
	}
	if len(cfg.Firewall.AllowlistRanges) != 1 {
		t.Errorf("expected 1 unique allowlist range, got %d", len(cfg.Firewall.AllowlistRanges))
	}
	if len(cfg.Firewall.BlocklistRanges) != 1 {
		t.Errorf("expected 1 unique blocklist range, got %d", len(cfg.Firewall.BlocklistRanges))
	}

	// Verify host DNS records deduplicated
	hRecs := cfg.Hosts["dedup-test.loop"].Records
	if len(hRecs) != 3 {
		t.Errorf("expected 3 unique DNS records (A, AAAA, TXT), got %d: %v", len(hRecs), hRecs)
	}
}


