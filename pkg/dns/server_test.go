package dns

import (
	"testing"
	"ottergate/pkg/config"
)

func TestDnsServerHostMatching(t *testing.T) {
	cfg := &config.ServerConfig{
		Port: 53,
		Hosts: map[string]config.HostConfig{
			"exact.local": {
				Records: []config.DnsRecord{
					{Type: "A", Address: "10.0.0.1"},
				},
			},
			"*.wildcard.local": {
				Records: []config.DnsRecord{
					{Type: "A", Address: "10.0.0.2"},
				},
			},
			"*": {
				Records: []config.DnsRecord{
					{Type: "A", Address: "10.0.0.3"},
				},
			},
		},
	}

	server := NewDevDnsServer(cfg)

	// 1. Test IsLocalHost helper
	if !server.IsLocalHost("exact.local.") {
		t.Error("expected exact.local to be registered as local host")
	}
	if server.IsLocalHost("unknown.local") {
		t.Error("expected unknown.local not to be registered as local host")
	}

	// 2. Test findHostConfig exact match
	c1, ok1 := server.findHostConfig("exact.local")
	if !ok1 || len(c1.Records) != 1 || c1.Records[0].Address != "10.0.0.1" {
		t.Error("failed matching exact domain config")
	}

	// 3. Test findHostConfig wildcard match
	c2, ok2 := server.findHostConfig("sub.wildcard.local")
	if !ok2 || len(c2.Records) != 1 || c2.Records[0].Address != "10.0.0.2" {
		t.Error("failed matching wildcard domain config")
	}

	// 4. Test findHostConfig root wildcard fallback
	c3, ok3 := server.findHostConfig("fallback.other.local")
	if !ok3 || len(c3.Records) != 1 || c3.Records[0].Address != "10.0.0.3" {
		t.Error("failed falling back to root wildcard config")
	}
}

func TestDnsServerBlocklistPrecedence(t *testing.T) {
	cfg := &config.ServerConfig{
		Port: 53,
		Firewall: &config.FirewallConfig{
			DefaultPolicy:    "deny",
			AllowlistDomains: []string{"*.allowed.local"},
			BlocklistDomains: []string{"blocked.local", "*.malicious.local"},
		},
		Hosts: map[string]config.HostConfig{
			"blocked.local": {
				Records: []config.DnsRecord{
					{Type: "A", Address: "1.2.3.4"},
				},
			},
			"*": {
				Records: []config.DnsRecord{
					{Type: "A", Address: "1.2.3.5"},
				},
			},
		},
	}

	server := NewDevDnsServer(cfg)

	// Build DNS query for blocked.local
	wire := NewDnsWireFormat(nil)
	wire.WriteUint16(0x1234) // ID
	wire.WriteUint16(0x0100) // standard query with RD=1
	wire.WriteUint16(1)      // QDCOUNT
	wire.WriteUint16(0)      // ANCOUNT
	wire.WriteUint16(0)      // NSCOUNT
	wire.WriteUint16(0)      // ARCOUNT
	wire.WriteDomainName("blocked.local")
	wire.WriteUint16(1) // A
	wire.WriteUint16(1) // IN
	query := wire.Finish()

	resp := server.Resolve(query, "172.20.0.100")
	if resp == nil {
		t.Fatal("expected DNS error response, got nil")
	}

	rcode := int(resp[3] & 0x0f)
	if rcode != config.DnsRcodeRefused {
		t.Errorf("expected RCODE REFUSED (%d) for blocked domain, got %d", config.DnsRcodeRefused, rcode)
	}
}

func TestBuildSingleAnswerInvalidRdata(t *testing.T) {
	server := NewDevDnsServer(&config.ServerConfig{})

	// Invalid A record address should return nil rather than 0-length record
	ans := server.buildSingleAnswer(config.DnsRecord{
		Type:    "A",
		Address: "not-an-ip",
	})
	if ans != nil {
		t.Errorf("expected nil answer for invalid A record address, got %x", ans)
	}

	// Invalid AAAA record address
	ans6 := server.buildSingleAnswer(config.DnsRecord{
		Type:    "AAAA",
		Address: "invalid:ipv6::xyz",
	})
	if ans6 != nil {
		t.Errorf("expected nil answer for invalid AAAA record address, got %x", ans6)
	}
}
