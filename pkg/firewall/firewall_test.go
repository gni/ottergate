package firewall

import (
	"testing"
	"ottergate/pkg/config"
)

func TestMatchCidr(t *testing.T) {
	if !Engine.MatchCidr("192.168.1.15", "192.168.1.0/24") {
		t.Error("expected 192.168.1.15 to match 192.168.1.0/24")
	}
	if Engine.MatchCidr("10.0.0.1", "192.168.1.0/24") {
		t.Error("did not expect 10.0.0.1 to match 192.168.1.0/24")
	}
}

func TestMatchDomain(t *testing.T) {
	if !Engine.MatchDomain("sub.example.com", "*.example.com") {
		t.Error("expected sub.example.com to match *.example.com")
	}
	if !Engine.MatchDomain("sub.sub.example.com", "*.example.com") {
		t.Error("expected sub.sub.example.com to match *.example.com")
	}
	if Engine.MatchDomain("example.com.org", "*.example.com") {
		t.Error("did not expect example.com.org to match *.example.com")
	}
}

func TestIsRestrictedOutbound(t *testing.T) {
	restricted := []string{
		"127.0.0.1",
		"10.0.0.5",
		"192.168.1.100",
		"172.16.50.2",
		"169.254.169.254",
		"::1",
		"fe80::1",
		"fc00::9",
	}

	for _, ip := range restricted {
		if !Engine.IsRestrictedOutbound(ip) {
			t.Errorf("expected IP %s to be restricted as outbound target (SSRF prevention)", ip)
		}
	}

	allowed := []string{
		"8.8.8.8",
		"1.1.1.1",
		"142.250.190.46",
	}

	for _, ip := range allowed {
		if Engine.IsRestrictedOutbound(ip) {
			t.Errorf("expected public IP %s to NOT be restricted outbound target", ip)
		}
	}
}

func TestEvaluateIp(t *testing.T) {
	fw := &config.FirewallConfig{
		DefaultPolicy:    "deny",
		AllowlistIps:     []string{"192.168.1.50"},
		BlocklistIps:     []string{"8.8.8.8"},
		BlocklistRanges:  []string{"192.168.2.0/24"},
	}

	if Engine.EvaluateIp("8.8.8.8", fw) != "DENY" {
		t.Error("expected blocklisted IP 8.8.8.8 to be denied")
	}
	if Engine.EvaluateIp("192.168.2.15", fw) != "DENY" {
		t.Error("expected IP in blocklisted CIDR to be denied")
	}
	if Engine.EvaluateIp("192.168.1.50", fw) != "ALLOW" {
		t.Error("expected allowlisted IP to be allowed")
	}
	if Engine.EvaluateIp("8.8.4.4", fw) != "DENY" {
		t.Error("expected default policy 'deny' to apply to unlisted IP")
	}
}

func TestEvaluateOutboundSecurity(t *testing.T) {
	fw := &config.FirewallConfig{
		DefaultPolicy: "deny",
		AllowlistIps: []string{
			"172.21.0.100", // explicitly allowed backend
		},
		BlocklistIps: []string{
			"169.254.169.254",
			"100.100.100.200",
		},
		AllowlistRanges: []string{
			"0.0.0.0/0", // broad egress range
		},
		BlocklistRanges: []string{
			"10.0.0.0/8",
			"172.16.0.0/12",
			"192.168.0.0/16",
			"127.0.0.0/8",
			"169.254.0.0/16",
		},
	}

	// 1. Cloud metadata must be denied even when 0.0.0.0/0 is in allowlist_ranges
	if Engine.EvaluateOutbound("169.254.169.254", fw) != "DENY" {
		t.Error("expected 169.254.169.254 to be DENIED by SSRF firewall")
	}

	// 2. Localhost must be denied
	if Engine.EvaluateOutbound("127.0.0.1", fw) != "DENY" {
		t.Error("expected 127.0.0.1 to be DENIED by SSRF firewall")
	}

	// 3. RFC 1918 private IPs not explicitly in allowlist_ips must be denied
	if Engine.EvaluateOutbound("10.0.0.1", fw) != "DENY" {
		t.Error("expected 10.0.0.1 to be DENIED by SSRF firewall")
	}
	if Engine.EvaluateOutbound("192.168.1.1", fw) != "DENY" {
		t.Error("expected 192.168.1.1 to be DENIED by SSRF firewall")
	}

	// 4. Explicit single IP in allowlist_ips (not in blocklist) is allowed
	if Engine.EvaluateOutbound("172.21.0.100", fw) != "ALLOW" {
		t.Error("expected explicitly allowlisted 172.21.0.100 to be ALLOWED")
	}

	// 5. Legitimate public IPs matching 0.0.0.0/0 are allowed
	if Engine.EvaluateOutbound("8.8.8.8", fw) != "ALLOW" {
		t.Error("expected public IP 8.8.8.8 to be ALLOWED")
	}
	if Engine.EvaluateOutbound("1.1.1.1", fw) != "ALLOW" {
		t.Error("expected public IP 1.1.1.1 to be ALLOWED")
	}
}

func TestMatchDomainSecurityEdgeCases(t *testing.T) {
	// Trailing dots bypass prevention
	if !Engine.MatchDomain("malicious.example.", "malicious.example") {
		t.Error("expected trailing dot to match exact domain pattern")
	}
	if !Engine.MatchDomain("malicious.example..", "malicious.example") {
		t.Error("expected multiple trailing dots to match exact domain pattern")
	}
	if !Engine.MatchDomain("sub.malicious.example.", "*.malicious.example") {
		t.Error("expected trailing dot to match wildcard pattern")
	}
	if !Engine.MatchDomain("sub.malicious.example..", "*.malicious.example") {
		t.Error("expected multiple trailing dots to match wildcard pattern")
	}

	// Apex domain matching on wildcard pattern
	if !Engine.MatchDomain("openai.com", "*.openai.com") {
		t.Error("expected apex domain openai.com to match wildcard *.openai.com")
	}
	if !Engine.MatchDomain("api.openai.com", "*.openai.com") {
		t.Error("expected subdomain api.openai.com to match wildcard *.openai.com")
	}

	// Case insensitivity & whitespace trimming
	if !Engine.MatchDomain("  API.OpenAI.Com.  ", "*.openai.com") {
		t.Error("expected case and whitespace to be normalized")
	}

	// Non-matching domains
	if Engine.MatchDomain("notopenai.com", "*.openai.com") {
		t.Error("expected notopenai.com to NOT match *.openai.com")
	}
	if Engine.MatchDomain("openai.com.attacker.com", "*.openai.com") {
		t.Error("expected subdomain spoofing openai.com.attacker.com to NOT match *.openai.com")
	}
}

func TestNormalizeIpWithZone(t *testing.T) {
	norm := Engine.NormalizeIp("fe80::1%eth0")
	if norm != "fe80::1" {
		t.Errorf("expected fe80::1, got %s", norm)
	}
	if !Engine.IsRestrictedOutbound("fe80::1%eth0") {
		t.Errorf("expected %s to be restricted outbound", "fe80::1%eth0")
	}

	// Test CIDR caching
	if !Engine.MatchCidr("10.1.2.3", "10.0.0.0/8") {
		t.Error("expected 10.1.2.3 in 10.0.0.0/8")
	}
	// Second call hits cache
	if !Engine.MatchCidr("10.99.88.77", "10.0.0.0/8") {
		t.Error("expected 10.99.88.77 in 10.0.0.0/8 (cached)")
	}
}
