package firewall

import (
	"net"
	"strings"
	"sync"
	"ottergate/pkg/config"
)

type FirewallEngine struct{}

var Engine = &FirewallEngine{}

var cidrCache sync.Map // map[string]*net.IPNet

func (f *FirewallEngine) MatchCidr(ipStr, cidrStr string) bool {
	normIp := f.NormalizeIp(ipStr)
	ip := net.ParseIP(normIp)
	if ip == nil {
		return false
	}

	var ipNet *net.IPNet
	if val, ok := cidrCache.Load(cidrStr); ok {
		ipNet = val.(*net.IPNet)
	} else {
		var err error
		_, ipNet, err = net.ParseCIDR(cidrStr)
		if err != nil {
			return false
		}
		cidrCache.Store(cidrStr, ipNet)
	}

	return ipNet.Contains(ip)
}

func (f *FirewallEngine) MatchDomain(domain, pattern string) bool {
	normDomain := strings.ToLower(strings.TrimRight(strings.TrimSpace(domain), "."))
	normPattern := strings.ToLower(strings.TrimRight(strings.TrimSpace(pattern), "."))

	if normPattern == "*" {
		return true
	}
	if normDomain == "" || normPattern == "" {
		return false
	}

	if normPattern == normDomain {
		return true
	}

	if strings.HasPrefix(normPattern, "*.") {
		suffix := normPattern[2:]
		if suffix != "" && (normDomain == suffix || strings.HasSuffix(normDomain, "."+suffix)) {
			return true
		}
	} else if strings.HasPrefix(normPattern, ".") {
		suffix := normPattern[1:]
		if suffix != "" && (normDomain == suffix || strings.HasSuffix(normDomain, "."+suffix)) {
			return true
		}
	}

	return false
}

func (f *FirewallEngine) NormalizeIp(ipStr string) string {
	trimmed := strings.TrimSpace(ipStr)
	trimmed = strings.Trim(trimmed, "[]")
	// Strip IPv6 zone index if present (e.g. fe80::1%eth0)
	if idx := strings.Index(trimmed, "%"); idx != -1 {
		trimmed = trimmed[:idx]
	}
	ip := net.ParseIP(trimmed)
	if ip == nil {
		return trimmed
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String()
	}
	return ip.String()
}

func (f *FirewallEngine) IsRestrictedOutbound(ipStr string) bool {
	normalized := f.NormalizeIp(ipStr)
	ip := net.ParseIP(normalized)
	if ip == nil {
		return true // treat unparseable as restricted
	}

	// Standard library checks for loopback, multicast, unspecified
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}

	// IPv4 Checks
	if ip4 := ip.To4(); ip4 != nil {
		b0 := ip4[0]
		b1 := ip4[1]
		b2 := ip4[2]

		if b0 == 0 { // 0.0.0.0/8
			return true
		}
		if b0 == 10 { // 10.0.0.0/8
			return true
		}
		if b0 == 127 { // 127.0.0.0/8
			return true
		}
		if b0 == 100 && b1 >= 64 && b1 <= 127 { // 100.64.0.0/10 CGNAT
			return true
		}
		if b0 == 169 && b1 == 254 { // 169.254.0.0/16 Link-Local / Cloud Metadata
			return true
		}
		if b0 == 172 && b1 >= 16 && b1 <= 31 { // 172.16.0.0/12
			return true
		}
		if b0 == 192 && b1 == 168 { // 192.168.0.0/16
			return true
		}
		if b0 == 192 && b1 == 0 && b2 == 0 { // 192.0.0.0/24 IETF Protocol
			return true
		}
		if b0 == 192 && b1 == 0 && b2 == 2 { // 192.0.2.0/24 TEST-NET-1
			return true
		}
		if b0 == 198 && (b1 == 18 || b1 == 19) { // 198.18.0.0/15 Benchmarking
			return true
		}
		if b0 == 198 && b1 == 51 && b2 == 100 { // 198.51.100.0/24 TEST-NET-2
			return true
		}
		if b0 == 203 && b1 == 0 && b2 == 113 { // 203.0.113.0/24 TEST-NET-3
			return true
		}
		if b0 >= 224 { // Multicast & Reserved (224.0.0.0 - 255.255.255.255)
			return true
		}
		return false
	}

	// IPv6 Checks
	if ip.To4() == nil && len(ip) == 16 {
		if ip.IsPrivate() {
			return true
		}
		// Loopback & Unspecified check (::1 or ::)
		normalizedIPv6 := strings.ToLower(ip.String())
		if normalizedIPv6 == "::1" || normalizedIPv6 == "::" {
			return true
		}
		// fc00::/7 Unique Local Address (ULA) check: first 7 bits are 1111110 (0xfc or 0xfd)
		if (ip[0] & 0xfe) == 0xfc {
			return true
		}
		// fe80::/10 Link-Local address check
		if ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80 {
			return true
		}
		// fec0::/10 Site-Local (deprecated)
		if ip[0] == 0xfe && (ip[1] & 0xc0) == 0xc0 {
			return true
		}
		// ff00::/8 Multicast
		if ip[0] == 0xff {
			return true
		}
		// 2001:db8::/32 Documentation
		if ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d && ip[3] == 0xb8 {
			return true
		}
		// 100::/64 Discard-only
		if ip[0] == 0x01 && ip[1] == 0x00 {
			allZero := true
			for k := 2; k < 8; k++ {
				if ip[k] != 0 {
					allZero = false
					break
				}
			}
			if allZero {
				return true
			}
		}
	}

	return false
}

func (f *FirewallEngine) matchBlocklistIps(normalized string, fw *config.FirewallConfig) bool {
	if fw == nil {
		return false
	}
	for _, bip := range fw.BlocklistIps {
		if f.NormalizeIp(bip) == normalized {
			return true
		}
	}
	return false
}

func (f *FirewallEngine) matchBlocklistRanges(normalized string, fw *config.FirewallConfig) bool {
	if fw == nil {
		return false
	}
	for _, rangeStr := range fw.BlocklistRanges {
		if f.MatchCidr(normalized, rangeStr) {
			return true
		}
	}
	return false
}

func (f *FirewallEngine) matchAllowlistIps(normalized string, fw *config.FirewallConfig) bool {
	if fw == nil {
		return false
	}
	for _, ip := range fw.AllowlistIps {
		if f.NormalizeIp(ip) == normalized {
			return true
		}
	}
	return false
}

func (f *FirewallEngine) matchAllowlistRanges(normalized string, fw *config.FirewallConfig) bool {
	if fw == nil {
		return false
	}
	for _, rangeStr := range fw.AllowlistRanges {
		if f.MatchCidr(normalized, rangeStr) {
			return true
		}
	}
	return false
}

func (f *FirewallEngine) EvaluateOutbound(ipStr string, fw *config.FirewallConfig) string {
	normalized := f.NormalizeIp(ipStr)

	// 1. Explicit Blocklist IP check (exact blocklist IP always denies)
	if fw != nil {
		if f.matchBlocklistIps(normalized, fw) {
			return "DENY"
		}

		// 2. Explicit Allowlist IP check (specific host exception)
		if f.matchAllowlistIps(normalized, fw) {
			return "ALLOW"
		}

		// 3. Blocklist CIDR check
		if f.matchBlocklistRanges(normalized, fw) {
			return "DENY"
		}
	}

	// 4. Restricted Outbound (Strict SSRF Protection)
	// Broad ranges like 0.0.0.0/0 can NEVER bypass SSRF protection
	if f.IsRestrictedOutbound(normalized) {
		return "DENY"
	}

	// 5. Evaluate allowlist ranges / default policy for permitted public IPs
	if fw != nil {
		if f.matchAllowlistRanges(normalized, fw) {
			return "ALLOW"
		}
		if fw.DefaultPolicy == "deny" && (len(fw.AllowlistIps) > 0 || len(fw.AllowlistRanges) > 0) {
			return "DENY"
		}
	}

	return "ALLOW"
}

func (f *FirewallEngine) EvaluateIp(ipStr string, fw *config.FirewallConfig) string {
	if fw == nil {
		return "ALLOW"
	}

	normalized := f.NormalizeIp(ipStr)
	ip := net.ParseIP(normalized)
	if ip == nil {
		return "DENY"
	}

	// 1. Blocklist IP checks
	if f.matchBlocklistIps(normalized, fw) {
		return "DENY"
	}

	// 2. Allowlist IP checks
	if f.matchAllowlistIps(normalized, fw) {
		return "ALLOW"
	}

	// 3. Blocklist CIDR checks
	if f.matchBlocklistRanges(normalized, fw) {
		return "DENY"
	}

	// 4. Allowlist CIDR checks
	if f.matchAllowlistRanges(normalized, fw) {
		return "ALLOW"
	}

	if fw.DefaultPolicy == "allow" {
		return "ALLOW"
	}
	return "DENY"
}

func (f *FirewallEngine) EvaluateDomain(domain string, fw *config.FirewallConfig) string {
	if fw == nil {
		return "ALLOW"
	}

	// Blocklist Domain checks
	for _, pattern := range fw.BlocklistDomains {
		if f.MatchDomain(domain, pattern) {
			return "DENY"
		}
	}

	// Allowlist Domain checks
	for _, pattern := range fw.AllowlistDomains {
		if f.MatchDomain(domain, pattern) {
			return "ALLOW"
		}
	}

	if fw.DefaultPolicy == "allow" {
		return "ALLOW"
	}
	return "DENY"
}
