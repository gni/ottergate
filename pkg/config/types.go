package config

import (
	"net"
	"strings"
)

type DnsRecord struct {
	Type     string   `json:"type"`
	Address  string   `json:"address,omitempty"`  // A, AAAA
	Target   string   `json:"target,omitempty"`   // CNAME, NS, SRV, PTR
	Data     []string `json:"data,omitempty"`     // TXT
	Priority *int     `json:"priority,omitempty"` // MX, SRV
	Exchange string   `json:"exchange,omitempty"` // MX
	Weight   *int     `json:"weight,omitempty"`   // SRV
	Port     *int     `json:"port,omitempty"`     // SRV
}

type TlsConfig struct {
	Cert       string `json:"cert"`
	Key        string `json:"key"`
	Ca         string `json:"ca,omitempty"`
	ServerName string `json:"serverName,omitempty"`
}

type UrlRule struct {
	Path     string            `json:"path"`
	Headers  map[string]string `json:"headers,omitempty"`
	Upstream string            `json:"upstream,omitempty"`
}

type HttpProxyConfig struct {
	Enabled             bool              `json:"enabled"`
	Upstream            string            `json:"upstream,omitempty"`
	UpstreamHost        string            `json:"upstreamHost,omitempty"`
	Headers             map[string]string `json:"headers,omitempty"`
	UrlRules            []UrlRule         `json:"url_rules,omitempty"`
	ForwardRequestBody  bool              `json:"forwardRequestBody"`
	MaxRequestBodyBytes int64             `json:"maxRequestBodyBytes,omitempty"`
	ClientTls           *TlsConfig        `json:"clientTls,omitempty"`
}

type TlsProxyConfig struct {
	TargetPort int    `json:"targetPort,omitempty"`
	TargetIp   string `json:"targetIp,omitempty"`
}

type RedirectConfig struct {
	Enabled bool   `json:"enabled"`
	Code    int    `json:"code"`
	Target  string `json:"target"`
}

type HostConfig struct {
	Records   []DnsRecord      `json:"records,omitempty"`
	HttpProxy *HttpProxyConfig `json:"http_proxy,omitempty"`
	TlsProxy  *TlsProxyConfig  `json:"tls_proxy,omitempty"`
	Redirect  *RedirectConfig  `json:"redirect,omitempty"`
}

type FirewallConfig struct {
	DefaultPolicy    string   `json:"defaultPolicy"` // "allow" or "deny"
	AllowlistDomains []string `json:"allowlist_domains,omitempty"`
	BlocklistDomains []string `json:"blocklist_domains,omitempty"`
	AllowlistRanges  []string `json:"allowlist_ranges,omitempty"`
	BlocklistRanges  []string `json:"blocklist_ranges,omitempty"`
	AllowlistIps     []string `json:"allowlist_ips,omitempty"`
	BlocklistIps     []string `json:"blocklist_ips,omitempty"`
}

type ControlPlaneConfig struct {
	Enabled    *bool      `json:"enabled,omitempty"`
	Port       int        `json:"port,omitempty"`
	SocketPath string     `json:"socketPath,omitempty"`
	ApiKey     string     `json:"apiKey,omitempty"`
	Tls        *TlsConfig `json:"tls,omitempty"`
}

type ClientConfig struct {
	Name     string                `json:"name,omitempty"`
	IP       string                `json:"ip,omitempty"`
	Headers  map[string]string     `json:"headers,omitempty"`
	Firewall *FirewallConfig       `json:"firewall,omitempty"`
	Hosts    map[string]HostConfig `json:"hosts,omitempty"`
}

type ServerConfig struct {
	Port                 int                     `json:"port"`
	HttpPort             *int                    `json:"httpPort,omitempty"`
	HttpsPort            *int                    `json:"httpsPort,omitempty"`
	Tls                  *TlsConfig              `json:"tls,omitempty"`
	DotPort              *int                    `json:"dotPort,omitempty"`
	DohPort              *int                    `json:"dohPort,omitempty"`
	FallbackDns          string                  `json:"fallbackDns,omitempty"`
	EnableIpv6           *bool                   `json:"enableIpv6,omitempty"`
	Firewall             *FirewallConfig         `json:"firewall,omitempty"`
	ControlPlane         *ControlPlaneConfig     `json:"controlPlane,omitempty"`
	DnsCacheMaxSize      int                     `json:"dnsCacheMaxSize,omitempty"`
	DnsCacheTtlMs        int                     `json:"dnsCacheTtlMs,omitempty"`
	MaxTcpConnections    int                     `json:"maxTcpConnections,omitempty"`
	TcpIdleTimeoutMs     int                     `json:"tcpIdleTimeoutMs,omitempty"`
	RateLimitMaxRequests int                     `json:"rateLimitMaxRequests,omitempty"`
	RateLimitWindowMs    int                     `json:"rateLimitWindowMs,omitempty"`
	UpstreamHttpProxy    string                  `json:"upstreamHttpProxy,omitempty"`
	UpstreamHttpsProxy   string                  `json:"upstreamHttpsProxy,omitempty"`
	UpstreamNoProxy      string                  `json:"upstreamNoProxy,omitempty"`
	Hosts                map[string]HostConfig   `json:"hosts"`
	Clients              map[string]ClientConfig `json:"clients,omitempty"`
	ClientHeaders        map[string]string       `json:"clientHeaders,omitempty"`
}

// IsIpv6Enabled returns true if IPv6 is enabled in configuration (defaults to true if unspecified).
func IsIpv6Enabled(cfg *ServerConfig) bool {
	if cfg == nil || cfg.EnableIpv6 == nil {
		return true
	}
	return *cfg.EnableIpv6
}

// FindSpecificHostConfig looks up a specific host configuration in ServerConfig
// by exact match or wildcard suffix match (*.domain.com), excluding root wildcard (*).
func FindSpecificHostConfig(cfg *ServerConfig, hostname string) (HostConfig, bool) {
	if cfg == nil || cfg.Hosts == nil {
		return HostConfig{}, false
	}
	normalizedName := strings.ToLower(strings.TrimRight(strings.TrimSpace(hostname), "."))
	if normalizedName == "" || normalizedName == "*" {
		return HostConfig{}, false
	}

	// 1. Exact match
	if val, ok := cfg.Hosts[normalizedName]; ok {
		return val, true
	}

	// 2. Wildcard match (*.suffix)
	labels := strings.Split(normalizedName, ".")
	for i := 1; i < len(labels); i++ {
		suffix := strings.Join(labels[i:], ".")
		wildcardKey := "*." + suffix
		if val, ok := cfg.Hosts[wildcardKey]; ok {
			return val, true
		}
	}

	return HostConfig{}, false
}

// FindHostConfig looks up a host configuration in ServerConfig by exact match,
// wildcard suffix match (*.domain.com), or root wildcard fallback (*).
func FindHostConfig(cfg *ServerConfig, hostname string) (HostConfig, bool) {
	if cfg == nil || cfg.Hosts == nil {
		return HostConfig{}, false
	}

	// First try specific host match
	if val, ok := FindSpecificHostConfig(cfg, hostname); ok {
		return val, true
	}

	// Fallback to root wildcard match (*)
	if val, ok := cfg.Hosts["*"]; ok {
		return val, true
	}

	return HostConfig{}, false
}

// GetEffectiveConfig returns a layered ServerConfig tailored for the specified clientIp.
// If no client-specific configuration is matched, base is returned unmodified ("if no config take global").
// If a client-specific configuration matches, it overrides or augments hosts, firewall rules, and headers.
func GetEffectiveConfig(base *ServerConfig, clientIp string) *ServerConfig {
	if base == nil {
		return nil
	}
	cleanClientIp := strings.TrimSpace(clientIp)
	if cleanClientIp == "" || len(base.Clients) == 0 {
		return base
	}

	var matchedClient *ClientConfig

	// 1. Exact IP key match
	if cfg, ok := base.Clients[cleanClientIp]; ok {
		matchedClient = &cfg
	} else {
		// 2. Check by IP field inside ClientConfig
		for _, cfg := range base.Clients {
			if cfg.IP == cleanClientIp {
				matchedClient = &cfg
				break
			}
		}
	}

	// 3. Check by CIDR subnet match if not found by exact IP
	if matchedClient == nil {
		parsedClientIp := net.ParseIP(cleanClientIp)
		if parsedClientIp != nil {
			for key, cfg := range base.Clients {
				if strings.Contains(key, "/") {
					if _, ipNet, err := net.ParseCIDR(key); err == nil {
						if ipNet.Contains(parsedClientIp) {
							matchedClient = &cfg
							break
						}
					}
				}
			}
		}
	}

	if matchedClient == nil {
		return base
	}

	eff := *base

	// Client-level headers
	if len(matchedClient.Headers) > 0 {
		mergedHeaders := make(map[string]string, len(matchedClient.Headers))
		for k, v := range matchedClient.Headers {
			mergedHeaders[k] = v
		}
		eff.ClientHeaders = mergedHeaders
	}

	// Firewall merging
	if matchedClient.Firewall != nil {
		effFw := &FirewallConfig{}
		if base.Firewall != nil {
			*effFw = *base.Firewall
		}
		cfw := matchedClient.Firewall

		if cfw.DefaultPolicy != "" {
			effFw.DefaultPolicy = cfw.DefaultPolicy
		}
		effFw.AllowlistDomains = mergeUniqueStrings(effFw.AllowlistDomains, cfw.AllowlistDomains)
		effFw.BlocklistDomains = mergeUniqueStrings(effFw.BlocklistDomains, cfw.BlocklistDomains)
		effFw.AllowlistIps = mergeUniqueStrings(effFw.AllowlistIps, cfw.AllowlistIps)
		effFw.BlocklistIps = mergeUniqueStrings(effFw.BlocklistIps, cfw.BlocklistIps)
		effFw.AllowlistRanges = mergeUniqueStrings(effFw.AllowlistRanges, cfw.AllowlistRanges)
		effFw.BlocklistRanges = mergeUniqueStrings(effFw.BlocklistRanges, cfw.BlocklistRanges)

		eff.Firewall = effFw
	}

	// Hosts merging
	if len(matchedClient.Hosts) > 0 {
		effHosts := make(map[string]HostConfig, len(base.Hosts)+len(matchedClient.Hosts))
		for k, v := range base.Hosts {
			effHosts[k] = v
		}
		for k, v := range matchedClient.Hosts {
			normK := strings.ToLower(strings.TrimRight(strings.TrimSpace(k), "."))
			if existing, exists := effHosts[normK]; exists {
				mergedHost := existing
				if len(v.Records) > 0 {
					mergedHost.Records = v.Records
				}
				if v.HttpProxy != nil {
					if mergedHost.HttpProxy == nil {
						mergedHost.HttpProxy = v.HttpProxy
					} else {
						proxyCopy := *mergedHost.HttpProxy
						if v.HttpProxy.Upstream != "" {
							proxyCopy.Upstream = v.HttpProxy.Upstream
						}
						if len(v.HttpProxy.Headers) > 0 {
							hdrCopy := make(map[string]string)
							for hk, hv := range proxyCopy.Headers {
								hdrCopy[hk] = hv
							}
							for hk, hv := range v.HttpProxy.Headers {
								hdrCopy[hk] = hv
							}
							proxyCopy.Headers = hdrCopy
						}
						if len(v.HttpProxy.UrlRules) > 0 {
							proxyCopy.UrlRules = append(proxyCopy.UrlRules, v.HttpProxy.UrlRules...)
						}
						mergedHost.HttpProxy = &proxyCopy
					}
				}
				if v.TlsProxy != nil {
					mergedHost.TlsProxy = v.TlsProxy
				}
				if v.Redirect != nil {
					mergedHost.Redirect = v.Redirect
				}
				effHosts[normK] = mergedHost
			} else {
				effHosts[normK] = v
			}
		}
		eff.Hosts = effHosts
	}

	return &eff
}

func mergeUniqueStrings(base []string, override []string) []string {
	if len(override) == 0 {
		return base
	}
	seen := make(map[string]bool, len(base)+len(override))
	result := make([]string, 0, len(base)+len(override))
	for _, item := range base {
		norm := strings.TrimSpace(item)
		if norm != "" && !seen[norm] {
			seen[norm] = true
			result = append(result, item)
		}
	}
	for _, item := range override {
		norm := strings.TrimSpace(item)
		if norm != "" && !seen[norm] {
			seen[norm] = true
			result = append(result, item)
		}
	}
	return result
}

const (
	DnsClassIn = 1

	DnsTypeA      = 1
	DnsTypeNS     = 2
	DnsTypeCNAME  = 5
	DnsTypeSOA    = 6
	DnsTypePTR    = 12
	DnsTypeMX     = 15
	DnsTypeTXT    = 16
	DnsTypeAAAA   = 28
	DnsTypeSRV    = 33
	DnsTypeOPT    = 41
	DnsTypeDS     = 43
	DnsTypeRRSIG  = 46
	DnsTypeNSEC   = 47
	DnsTypeDNSKEY = 48
	DnsTypeNSEC3  = 50
	DnsTypeANY    = 255

	DnsOpcodeQuery  = 0
	DnsOpcodeIquery = 1
	DnsOpcodeStatus = 2

	DnsRcodeNoError  = 0
	DnsRcodeFormErr  = 1
	DnsRcodeServFail = 2
	DnsRcodeNxDomain = 3
	DnsRcodeNotImp   = 4
	DnsRcodeRefused  = 5

	FlagQR = 1 << 15
	FlagAA = 1 << 10
	FlagTC = 1 << 9
	FlagRD = 1 << 8
	FlagRA = 1 << 7
	FlagAD = 1 << 5
	FlagCD = 1 << 4
)
