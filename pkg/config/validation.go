package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

type ConfigValidationError struct {
	Msg string
}

func (e ConfigValidationError) Error() string {
	return e.Msg
}

var (
	labelRegex      = regexp.MustCompile(`^[a-zA-Z0-9_]([a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?$`)
	headerNameRegex = regexp.MustCompile(`^[a-zA-Z0-9\-]+$`)
)

func deduplicateSlice(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[string]bool, len(in))
	res := make([]string, 0, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			res = append(res, s)
		}
	}
	return res
}

func IsValidHostname(hostname string) bool {
	hostname = strings.TrimRight(strings.TrimSpace(hostname), ".")
	if len(hostname) > 253 || len(hostname) == 0 {
		return false
	}
	parts := strings.Split(hostname, ".")
	if len(parts) > 16 {
		return false
	}
	for _, part := range parts {
		if len(part) == 0 || len(part) > 63 || !labelRegex.MatchString(part) {
			return false
		}
	}
	return true
}

func IsValidIPv4(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil && parsed.To4() != nil
}

func IsValidIPv6(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil && parsed.To4() == nil
}

func cleanIPString(ipStr string) string {
	cleaned := strings.Trim(strings.TrimSpace(ipStr), "[]")
	if idx := strings.Index(cleaned, "%"); idx != -1 {
		cleaned = cleaned[:idx]
	}
	return cleaned
}

func IsPrivateOrLoopbackIP(ipStr string) bool {
	ip := net.ParseIP(cleanIPString(ipStr))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		b0 := ip4[0]
		b1 := ip4[1]
		b2 := ip4[2]
		return b0 == 0 ||
			b0 == 10 ||
			b0 == 127 ||
			(b0 == 100 && b1 >= 64 && b1 <= 127) ||
			(b0 == 169 && b1 == 254) ||
			(b0 == 172 && b1 >= 16 && b1 <= 31) ||
			(b0 == 192 && b1 == 168) ||
			(b0 == 192 && b1 == 0 && b2 == 0) ||
			(b0 == 192 && b1 == 0 && b2 == 2) ||
			(b0 == 198 && (b1 == 18 || b1 == 19)) ||
			(b0 == 198 && b1 == 51 && b2 == 100) ||
			(b0 == 203 && b1 == 0 && b2 == 113) ||
			b0 >= 224
	}
	if ip.IsPrivate() {
		return true
	}
	norm := strings.ToLower(ip.String())
	return norm == "::" || norm == "::1" || strings.HasPrefix(norm, "fe80:") || strings.HasPrefix(norm, "fc00:") || strings.HasPrefix(norm, "fd")
}

func IsLoopbackOrMetadataIP(ipStr string) bool {
	ip := net.ParseIP(cleanIPString(ipStr))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4[0] == 0 || ip4[0] == 127 || (ip4[0] == 169 && ip4[1] == 254)
	}
	norm := strings.ToLower(ip.String())
	return norm == "::" || norm == "::1" || strings.HasPrefix(norm, "fe80:")
}

func ValidatePort(port int) error {
	if port < 1 || port > 65535 {
		return ConfigValidationError{Msg: fmt.Sprintf("invalid port: %d (must be 1-65535)", port)}
	}
	return nil
}

func ValidateDnsRecord(r DnsRecord) error {
	switch r.Type {
	case "A":
		if !IsValidIPv4(r.Address) {
			return ConfigValidationError{Msg: fmt.Sprintf("invalid IPv4 address: %s", r.Address)}
		}
	case "AAAA":
		if !IsValidIPv6(r.Address) {
			return ConfigValidationError{Msg: fmt.Sprintf("invalid IPv6 address: %s", r.Address)}
		}
	case "CNAME", "NS", "PTR":
		if !IsValidHostname(r.Target) {
			return ConfigValidationError{Msg: fmt.Sprintf("invalid hostname target for %s: %s", r.Type, r.Target)}
		}
	case "TXT":
		if len(r.Data) == 0 {
			return ConfigValidationError{Msg: "TXT record must contain data"}
		}
		if len(r.Data) > 128 {
			return ConfigValidationError{Msg: "TXT record chunks density exceeds allocation policy"}
		}
		totalLen := 0
		for _, d := range r.Data {
			if len(d) > 255 {
				return ConfigValidationError{Msg: "TXT record data chunk exceeds 255 bytes"}
			}
			if strings.ContainsAny(d, "\r\n") {
				return ConfigValidationError{Msg: "TXT record data contains CRLF"}
			}
			totalLen += len(d)
		}
		if totalLen > 2048 {
			return ConfigValidationError{Msg: "aggregate TXT record data size exceeds 2048 bytes"}
		}
	case "MX":
		if !IsValidHostname(r.Exchange) {
			return ConfigValidationError{Msg: fmt.Sprintf("invalid MX exchange: %s", r.Exchange)}
		}
		if r.Priority == nil || *r.Priority < 0 || *r.Priority > 65535 {
			return ConfigValidationError{Msg: "invalid MX priority"}
		}
	case "SRV":
		if !IsValidHostname(r.Target) {
			return ConfigValidationError{Msg: fmt.Sprintf("invalid SRV target: %s", r.Target)}
		}
		if r.Priority == nil || *r.Priority < 0 || *r.Priority > 65535 {
			return ConfigValidationError{Msg: "invalid SRV priority"}
		}
		if r.Weight == nil || *r.Weight < 0 || *r.Weight > 65535 {
			return ConfigValidationError{Msg: "invalid SRV weight"}
		}
		if r.Port == nil {
			return ConfigValidationError{Msg: "invalid SRV port"}
		}
		if err := ValidatePort(*r.Port); err != nil {
			return err
		}
	default:
		return ConfigValidationError{Msg: fmt.Sprintf("unsupported DNS record type: %s", r.Type)}
	}
	return nil
}

func ValidateTls(tls *TlsConfig) error {
	if tls == nil {
		return nil
	}
	if len(tls.Cert) == 0 {
		return ConfigValidationError{Msg: "TLS cert cannot be empty"}
	}
	if len(tls.Key) == 0 {
		return ConfigValidationError{Msg: "TLS key cannot be empty"}
	}
	if tls.ServerName != "" && !IsValidHostname(tls.ServerName) {
		return ConfigValidationError{Msg: fmt.Sprintf("invalid TLS serverName: %s", tls.ServerName)}
	}
	return nil
}

func validateUpstreamUrl(rawUrl, prefix string) error {
	if strings.ContainsAny(rawUrl, "\r\n") {
		return ConfigValidationError{Msg: fmt.Sprintf("%s URL contains CRLF", prefix)}
	}
	if len(rawUrl) > 8192 {
		return ConfigValidationError{Msg: fmt.Sprintf("%s URL too long", prefix)}
	}
	parsed, err := url.Parse(rawUrl)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ConfigValidationError{Msg: fmt.Sprintf("invalid %s: %s", prefix, rawUrl)}
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || IsLoopbackOrMetadataIP(host) {
		return ConfigValidationError{Msg: fmt.Sprintf("%s specifies prohibited loopback or metadata infrastructure address range", prefix)}
	}
	return nil
}

func validateHeaderMap(headers map[string]string, contextName string) error {
	if len(headers) > 64 {
		return ConfigValidationError{Msg: fmt.Sprintf("%s headers exceed capacity limit", contextName)}
	}
	for k, v := range headers {
		if len(k) > 256 || !headerNameRegex.MatchString(k) {
			return ConfigValidationError{Msg: fmt.Sprintf("invalid header name in %s: %s", contextName, k)}
		}
		if strings.ContainsAny(v, "\r\n") {
			return ConfigValidationError{Msg: fmt.Sprintf("header value in %s %s contains CRLF", contextName, k)}
		}
		if len(v) > 8192 {
			return ConfigValidationError{Msg: fmt.Sprintf("header value in %s %s too long", contextName, k)}
		}
	}
	return nil
}

// validateUpstreamHost validates an HTTP authority without changing the network destination.
func validateUpstreamHost(value string) error {
	if value == "" {
		return nil
	}
	invalid := ConfigValidationError{Msg: "invalid upstreamHost: expected a hostname or IP address with an optional port"}
	u, err := url.Parse("http://" + value)
	if err != nil || u.Host != value || u.User != nil || u.Hostname() == "" || strings.HasSuffix(value, ":") {
		return invalid
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return invalid
		}
	}
	host := u.Hostname()
	if strings.HasPrefix(value, "[") {
		if net.ParseIP(host) == nil || !strings.Contains(host, ":") {
			return invalid
		}
		return nil
	}
	if strings.Contains(host, ":") {
		return invalid
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) == 0 || len(host) > 253 {
		return invalid
	}
	labelPattern := regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	for _, label := range strings.Split(host, ".") {
		if !labelPattern.MatchString(label) {
			return invalid
		}
	}
	return nil
}

func ValidateHttpProxy(hp *HttpProxyConfig) error {
	if hp == nil {
		return nil
	}
	if hp.Enabled {
		if len(hp.Upstream) == 0 {
			return ConfigValidationError{Msg: "HTTP proxy requires 'upstream' URL when enabled"}
		}
		if err := validateUpstreamUrl(hp.Upstream, "HTTP proxy upstream"); err != nil {
			return err
		}
	}
	if err := validateUpstreamHost(hp.UpstreamHost); err != nil {
		return err
	}
	if err := validateHeaderMap(hp.Headers, "HTTP proxy"); err != nil {
		return err
	}
	if hp.MaxRequestBodyBytes < -1 {
		return ConfigValidationError{Msg: "invalid maxRequestBodyBytes value (must be >= -1, where 0 or -1 disables the limit)"}
	}
	if hp.ClientTls != nil {
		if err := ValidateTls(hp.ClientTls); err != nil {
			return err
		}
	}
	for _, rule := range hp.UrlRules {
		if err := ValidateUrlRule(rule); err != nil {
			return err
		}
	}
	return nil
}

func ValidateUrlRule(rule UrlRule) error {
	if rule.Path == "" {
		return ConfigValidationError{Msg: "URL rule requires non-empty path"}
	}
	if strings.ContainsAny(rule.Path, "\r\n") {
		return ConfigValidationError{Msg: "URL rule path contains CRLF"}
	}
	if err := validateHeaderMap(rule.Headers, "URL rule"); err != nil {
		return err
	}
	if rule.Upstream != "" {
		if err := validateUpstreamUrl(rule.Upstream, "URL rule upstream"); err != nil {
			return err
		}
	}
	return nil
}

func ValidateTlsProxy(tp *TlsProxyConfig) error {
	if tp == nil {
		return nil
	}
	if tp.TargetPort != 0 {
		if err := ValidatePort(tp.TargetPort); err != nil {
			return err
		}
	}
	if tp.TargetIp != "" {
		if !IsValidIPv4(tp.TargetIp) && !IsValidIPv6(tp.TargetIp) {
			return ConfigValidationError{Msg: fmt.Sprintf("invalid TLS proxy target IP: %s", tp.TargetIp)}
		}
		if IsLoopbackOrMetadataIP(tp.TargetIp) {
			return ConfigValidationError{Msg: "TLS proxy target IP specifies restricted infrastructure address range"}
		}
	}
	return nil
}

func ValidateRedirect(rc *RedirectConfig) error {
	if rc == nil {
		return nil
	}
	if !rc.Enabled {
		return nil
	}
	validCodes := map[int]bool{301: true, 302: true, 303: true, 307: true, 308: true}
	if !validCodes[rc.Code] {
		return ConfigValidationError{Msg: fmt.Sprintf("invalid redirect status code: %d", rc.Code)}
	}
	if strings.ContainsAny(rc.Target, "\r\n") {
		return ConfigValidationError{Msg: "redirect target URL contains CRLF"}
	}
	if len(rc.Target) > 8192 {
		return ConfigValidationError{Msg: "redirect target URL too long"}
	}
	parsed, err := url.Parse(rc.Target)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ConfigValidationError{Msg: fmt.Sprintf("invalid redirect target URL: %s", rc.Target)}
	}
	return nil
}

func ValidateHostEntry(key string, hc *HostConfig, contextPrefix, contextName string) (string, error) {
	normalized := strings.ToLower(strings.TrimSuffix(key, "."))
	if normalized != "*" {
		contextStr := contextPrefix
		if contextName != "" {
			contextStr = fmt.Sprintf("%s %s", contextPrefix, contextName)
		}
		if strings.HasPrefix(normalized, "*.") {
			if !IsValidHostname(normalized[2:]) {
				return "", ConfigValidationError{Msg: fmt.Sprintf("invalid wildcard host in %s: %s", contextStr, key)}
			}
		} else {
			if !IsValidHostname(normalized) {
				return "", ConfigValidationError{Msg: fmt.Sprintf("invalid hostname in %s: %s", contextStr, key)}
			}
		}
	}
	seenRecords := make(map[string]bool)
	dedupedRecords := make([]DnsRecord, 0, len(hc.Records))
	for _, r := range hc.Records {
		if err := ValidateDnsRecord(r); err != nil {
			return "", err
		}
		prio := -1
		if r.Priority != nil {
			prio = *r.Priority
		}
		recKey := fmt.Sprintf("%s:%s:%s:%d:%s", r.Type, r.Address, r.Target, prio, strings.Join(r.Data, ","))
		if !seenRecords[recKey] {
			seenRecords[recKey] = true
			dedupedRecords = append(dedupedRecords, r)
		}
	}
	hc.Records = dedupedRecords
	if len(hc.Records) > 64 {
		return "", ConfigValidationError{Msg: "maximum records density capacity exceeded per routing label unit"}
	}
	if err := ValidateHttpProxy(hc.HttpProxy); err != nil {
		return "", err
	}
	if err := ValidateTlsProxy(hc.TlsProxy); err != nil {
		return "", err
	}
	if err := ValidateRedirect(hc.Redirect); err != nil {
		return "", err
	}
	return normalized, nil
}

func ValidateServerConfig(c *ServerConfig) error {
	if err := ValidatePort(c.Port); err != nil {
		return err
	}
	if c.HttpPort != nil {
		if err := ValidatePort(*c.HttpPort); err != nil {
			return err
		}
	}
	if c.HttpsPort != nil {
		if err := ValidatePort(*c.HttpsPort); err != nil {
			return err
		}
	}
	if c.DotPort != nil {
		if err := ValidatePort(*c.DotPort); err != nil {
			return err
		}
	}
	if c.DohPort != nil {
		if err := ValidatePort(*c.DohPort); err != nil {
			return err
		}
	}
	if c.FallbackDns != "" {
		if !IsValidIPv4(c.FallbackDns) {
			return ConfigValidationError{Msg: fmt.Sprintf("invalid fallback DNS: %s (must be IPv4)", c.FallbackDns)}
		}
		if IsPrivateOrLoopbackIP(c.FallbackDns) {
			return ConfigValidationError{Msg: fmt.Sprintf("security fallback violation: loopback or private network configuration disallowed for DNS upstream: %s", c.FallbackDns)}
		}
	}
	if c.UpstreamHttpProxy != "" {
		if err := validateUpstreamUrl(c.UpstreamHttpProxy, "upstreamHttpProxy"); err != nil {
			return err
		}
	}
	if c.UpstreamHttpsProxy != "" {
		if err := validateUpstreamUrl(c.UpstreamHttpsProxy, "upstreamHttpsProxy"); err != nil {
			return err
		}
	}
	if c.Tls != nil {
		if err := ValidateTls(c.Tls); err != nil {
			return err
		}
	}
	if c.Firewall != nil {
		f := c.Firewall
		if f.DefaultPolicy != "allow" && f.DefaultPolicy != "deny" {
			return ConfigValidationError{Msg: fmt.Sprintf("invalid firewall defaultPolicy: %s", f.DefaultPolicy)}
		}
		if len(f.AllowlistDomains) > 1000 || len(f.BlocklistDomains) > 1000 {
			return ConfigValidationError{Msg: "firewall domain metadata count policy limit violation"}
		}
		for _, d := range f.AllowlistDomains {
			if len(d) > 253 {
				return ConfigValidationError{Msg: "firewall domain too long"}
			}
		}
		for _, d := range f.BlocklistDomains {
			if len(d) > 253 {
				return ConfigValidationError{Msg: "firewall domain too long"}
			}
		}
		if len(f.AllowlistRanges) > 1000 || len(f.BlocklistRanges) > 1000 {
			return ConfigValidationError{Msg: "firewall network range capacity limit violation"}
		}
		for _, r := range f.AllowlistRanges {
			if _, _, err := net.ParseCIDR(r); err != nil {
				return ConfigValidationError{Msg: fmt.Sprintf("invalid firewall allowlist CIDR: %s", r)}
			}
		}
		for _, r := range f.BlocklistRanges {
			if _, _, err := net.ParseCIDR(r); err != nil {
				return ConfigValidationError{Msg: fmt.Sprintf("invalid firewall blocklist CIDR: %s", r)}
			}
		}
		if len(f.AllowlistIps) > 1000 || len(f.BlocklistIps) > 1000 {
			return ConfigValidationError{Msg: "firewall address registry size limit violation"}
		}
		for _, ip := range f.AllowlistIps {
			if !IsValidIPv4(ip) && !IsValidIPv6(ip) {
				return ConfigValidationError{Msg: fmt.Sprintf("invalid firewall allowlist IP: %s", ip)}
			}
		}
		for _, ip := range f.BlocklistIps {
			if !IsValidIPv4(ip) && !IsValidIPv6(ip) {
				return ConfigValidationError{Msg: fmt.Sprintf("invalid firewall blocklist IP: %s", ip)}
			}
		}
		f.AllowlistDomains = deduplicateSlice(f.AllowlistDomains)
		f.BlocklistDomains = deduplicateSlice(f.BlocklistDomains)
		f.AllowlistRanges = deduplicateSlice(f.AllowlistRanges)
		f.BlocklistRanges = deduplicateSlice(f.BlocklistRanges)
		f.AllowlistIps = deduplicateSlice(f.AllowlistIps)
		f.BlocklistIps = deduplicateSlice(f.BlocklistIps)
	}
	if c.ControlPlane != nil && c.ControlPlane.Port != 0 {
		if err := ValidatePort(c.ControlPlane.Port); err != nil {
			return err
		}
		if c.ControlPlane.Tls != nil {
			if err := ValidateTls(c.ControlPlane.Tls); err != nil {
				return err
			}
		}
	}

	if c.DnsCacheMaxSize < 1 || c.DnsCacheMaxSize > 100000 {
		if c.DnsCacheMaxSize == 0 {
			c.DnsCacheMaxSize = 1024
		} else {
			return ConfigValidationError{Msg: "invalid dnsCacheMaxSize (1-100000)"}
		}
	}
	if c.DnsCacheTtlMs < 0 || c.DnsCacheTtlMs > 3600000 {
		return ConfigValidationError{Msg: "invalid dnsCacheTtlMs (0-3600000)"}
	}
	if c.MaxTcpConnections < 1 || c.MaxTcpConnections > 10000 {
		if c.MaxTcpConnections == 0 {
			c.MaxTcpConnections = 100
		} else {
			return ConfigValidationError{Msg: "invalid maxTcpConnections (1-10000)"}
		}
	}
	if c.TcpIdleTimeoutMs < -1 || (c.TcpIdleTimeoutMs > 0 && c.TcpIdleTimeoutMs < 1000) {
		return ConfigValidationError{Msg: "invalid tcpIdleTimeoutMs value (must be >= -1, where 0 or -1 disables the timeout, or >= 1000ms)"}
	}
	if c.TcpIdleTimeoutMs == -1 {
		c.TcpIdleTimeoutMs = 0
	}
	if c.RateLimitMaxRequests < 0 || c.RateLimitMaxRequests > 100000 {
		return ConfigValidationError{Msg: "invalid rateLimitMaxRequests (0-100000)"}
	}
	if c.RateLimitWindowMs < 100 || c.RateLimitWindowMs > 60000 {
		if c.RateLimitWindowMs == 0 {
			c.RateLimitWindowMs = 1000
		} else {
			return ConfigValidationError{Msg: "invalid rateLimitWindowMs (100-60000)"}
		}
	}

	if len(c.Hosts) > 5000 {
		return ConfigValidationError{Msg: "hosts mapping allocation policy volume violation"}
	}

	normalizedHosts := make(map[string]HostConfig, len(c.Hosts))
	for key, hc := range c.Hosts {
		normalized, err := ValidateHostEntry(key, &hc, "configuration key", "")
		if err != nil {
			return err
		}
		normalizedHosts[normalized] = hc
	}
	c.Hosts = normalizedHosts

	if len(c.Clients) > 1000 {
		return ConfigValidationError{Msg: "client configuration count limit exceeded"}
	}
	for clientKey, clientCfg := range c.Clients {
		if strings.TrimSpace(clientKey) == "" {
			return ConfigValidationError{Msg: "empty client identifier key"}
		}
		if strings.ContainsAny(clientKey, "\x00\r\n\t/\\") {
			return ConfigValidationError{Msg: fmt.Sprintf("invalid characters in client identifier key: %s", clientKey)}
		}
		if clientCfg.IP != "" {
			cleanIP := cleanIPString(clientCfg.IP)
			if !IsValidIPv4(cleanIP) && !IsValidIPv6(cleanIP) {
				return ConfigValidationError{Msg: fmt.Sprintf("invalid client IP address for %s: %s", clientKey, clientCfg.IP)}
			}
		}
		if clientCfg.Firewall != nil {
			f := clientCfg.Firewall
			if f.DefaultPolicy != "" && f.DefaultPolicy != "allow" && f.DefaultPolicy != "deny" {
				return ConfigValidationError{Msg: fmt.Sprintf("invalid client firewall defaultPolicy for %s: %s", clientKey, f.DefaultPolicy)}
			}
			for _, r := range f.AllowlistRanges {
				if _, _, err := net.ParseCIDR(r); err != nil {
					return ConfigValidationError{Msg: fmt.Sprintf("invalid client allowlist CIDR for %s: %s", clientKey, r)}
				}
			}
			for _, r := range f.BlocklistRanges {
				if _, _, err := net.ParseCIDR(r); err != nil {
					return ConfigValidationError{Msg: fmt.Sprintf("invalid client blocklist CIDR for %s: %s", clientKey, r)}
				}
			}
			for _, ip := range f.AllowlistIps {
				if !IsValidIPv4(ip) && !IsValidIPv6(ip) {
					return ConfigValidationError{Msg: fmt.Sprintf("invalid client allowlist IP for %s: %s", clientKey, ip)}
				}
			}
			for _, ip := range f.BlocklistIps {
				if !IsValidIPv4(ip) && !IsValidIPv6(ip) {
					return ConfigValidationError{Msg: fmt.Sprintf("invalid client blocklist IP for %s: %s", clientKey, ip)}
				}
			}
			f.AllowlistDomains = deduplicateSlice(f.AllowlistDomains)
			f.BlocklistDomains = deduplicateSlice(f.BlocklistDomains)
			f.AllowlistRanges = deduplicateSlice(f.AllowlistRanges)
			f.BlocklistRanges = deduplicateSlice(f.BlocklistRanges)
			f.AllowlistIps = deduplicateSlice(f.AllowlistIps)
			f.BlocklistIps = deduplicateSlice(f.BlocklistIps)
		}
		for hk, hv := range clientCfg.Headers {
			if !headerNameRegex.MatchString(hk) {
				return ConfigValidationError{Msg: fmt.Sprintf("invalid client header name for %s: %s", clientKey, hk)}
			}
			if len(hv) > 8192 {
				return ConfigValidationError{Msg: fmt.Sprintf("client header value too long for %s: %s", clientKey, hk)}
			}
		}
		normalizedClientHosts := make(map[string]HostConfig, len(clientCfg.Hosts))
		for hKey, hVal := range clientCfg.Hosts {
			normalized, err := ValidateHostEntry(hKey, &hVal, "client", clientKey)
			if err != nil {
				return err
			}
			normalizedClientHosts[normalized] = hVal
		}
		clientCfg.Hosts = normalizedClientHosts
	}

	return nil
}

func ParseServerConfig(data []byte) (*ServerConfig, error) {
	var c ServerConfig
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	if err := ValidateServerConfig(&c); err != nil {
		return nil, err
	}
	return &c, nil
}
