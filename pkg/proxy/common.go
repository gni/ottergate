package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"ottergate/pkg/audit"
	"ottergate/pkg/config"
	"ottergate/pkg/firewall"
)

// copyWithIdleTimeout copies data between dst and src connections while respecting the idle timeout.
// If the destination supports CloseWrite, it gracefully half-closes the TCP connection on EOF.
func copyWithIdleTimeout(dst, src net.Conn, idleTimeout time.Duration) error {
	buf := make([]byte, 32*1024)
	for {
		if idleTimeout > 0 {
			_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
		} else {
			_ = src.SetReadDeadline(time.Time{})
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			if idleTimeout > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idleTimeout))
			} else {
				_ = dst.SetWriteDeadline(time.Time{})
			}
			_, werr := dst.Write(buf[:nr])
			if werr != nil {
				return werr
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				if cw, ok := dst.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				return nil
			}
			return rerr
		}
	}
}

// duplexCopy performs full-duplex copying between two connections, properly supporting
// TCP half-close so responses in flight can complete when one direction closes.
func duplexCopy(c1, c2 net.Conn, idleTimeout time.Duration) error {
	var wg sync.WaitGroup
	wg.Add(2)
	var errOnce sync.Once
	var firstErr error

	setErr := func(err error) {
		if err != nil && err != io.EOF && !errors.Is(err, net.ErrClosed) {
			errOnce.Do(func() {
				firstErr = err
			})
		}
	}

	copyOne := func(dst, src net.Conn) {
		defer func() {
			if r := recover(); r != nil {
				audit.Logger.Error(fmt.Sprintf("duplexCopy panic recovered: %v", r))
			}
			wg.Done()
		}()
		err := copyWithIdleTimeout(dst, src, idleTimeout)
		if err != nil {
			setErr(err)
			_ = dst.Close()
			_ = src.Close()
		}
	}

	go copyOne(c1, c2)
	go copyOne(c2, c1)

	wg.Wait()
	return firstErr
}

// cleanHostname extracts a normalized hostname without port, IPv6 enclosing brackets, or trailing dots.
func cleanHostname(rawHost string) string {
	rawHost = strings.TrimSpace(rawHost)
	if h, _, err := net.SplitHostPort(rawHost); err == nil {
		return strings.TrimRight(strings.Trim(h, "[]"), ".")
	}
	return strings.TrimRight(strings.Trim(rawHost, "[]"), ".")
}

// findHostConfig looks up a specific host configuration by exact match or wildcard suffix match (excluding root wildcard).
func findHostConfig(cfg *config.ServerConfig, hostname string) (config.HostConfig, bool) {
	return config.FindSpecificHostConfig(cfg, hostname)
}

// resolveHost resolves a hostname using local host records first, falling back to system DNS.
func resolveHost(hostname string, cfg *config.ServerConfig) ([]string, error) {
	ipv6Enabled := config.IsIpv6Enabled(cfg)
	hostConfig, ok := findHostConfig(cfg, hostname)
	if ok {
		var ips []string
		for _, r := range hostConfig.Records {
			if r.Type == "A" || (r.Type == "AAAA" && ipv6Enabled) {
				ips = append(ips, r.Address)
			}
		}
		if len(ips) > 0 {
			return ips, nil
		}
	}

	ips, err := net.LookupHost(hostname)
	if err != nil {
		return nil, err
	}
	if !ipv6Enabled {
		var v4Ips []string
		for _, ip := range ips {
			if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
				v4Ips = append(v4Ips, ip)
			}
		}
		if len(v4Ips) > 0 {
			return v4Ips, nil
		}
	}
	return ips, nil
}

// validateTargetIps validates target IPs against IPv6 settings, SSRF outbound policy, and firewall IP rules.
func validateTargetIps(targetIps []string, cfg *config.ServerConfig) error {
	ipv6Enabled := config.IsIpv6Enabled(cfg)
	var fw *config.FirewallConfig
	if cfg != nil {
		fw = cfg.Firewall
	}

	for _, ip := range targetIps {
		if !ipv6Enabled {
			if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil {
				return fmt.Errorf("IPv6 disabled: %s", ip)
			}
		}
		if firewall.Engine.EvaluateOutbound(ip, fw) == "DENY" {
			return fmt.Errorf("Restricted IP: (%s)", ip)
		}
		if firewall.Engine.EvaluateIp(ip, fw) == "DENY" {
			return fmt.Errorf("IP Blocked: %s", ip)
		}
	}
	return nil
}

// isControlPlaneTarget checks whether a destination port and target IPs access the local Control Plane port,
// preventing sandbox client loops or unauthorized internal access to the management plane.
func isControlPlaneTarget(targetPort int, targetIps []string, clientIp string, cfg *config.ServerConfig) bool {
	cpPort := 8080
	if cfg != nil && cfg.ControlPlane != nil && cfg.ControlPlane.Port != 0 {
		cpPort = cfg.ControlPlane.Port
	}
	if targetPort != cpPort {
		return false
	}
	for _, ip := range targetIps {
		if ip == "127.0.0.1" || strings.HasPrefix(ip, "127.") || ip == "::1" || (clientIp != "" && ip == clientIp) {
			return true
		}
	}
	return false
}

// isCrossClientBlocked enforces client isolation: clients may not connect laterally
// to other sandbox clients unless the destination IP is explicitly allowlisted.
func isCrossClientBlocked(clientIp string, targetIp string, cfg *config.ServerConfig) bool {
	if clientIp == "" || targetIp == "" {
		return false
	}
	normClient := firewall.Engine.NormalizeIp(clientIp)
	normTarget := firewall.Engine.NormalizeIp(targetIp)
	if normClient == normTarget {
		return false
	}
	if cfg != nil && cfg.Firewall != nil {
		for _, allowed := range cfg.Firewall.AllowlistIps {
			if firewall.Engine.NormalizeIp(allowed) == normTarget {
				return false
			}
		}
	}
	if audit.GlobalClientRegistry.IsKnownClient(targetIp) || audit.GlobalClientRegistry.IsKnownClient(normTarget) {
		return true
	}
	if sandboxSubnetsEnv := os.Getenv("OTTERGATE_SANDBOX_SUBNETS"); sandboxSubnetsEnv != "" {
		targetParsed := net.ParseIP(normTarget)
		if targetParsed != nil {
			for _, subnetStr := range strings.Split(sandboxSubnetsEnv, ",") {
				_, subnetNet, err := net.ParseCIDR(strings.TrimSpace(subnetStr))
				if err == nil && subnetNet.Contains(targetParsed) {
					return true
				}
			}
		}
	}
	return false
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// dialUpstreamViaProxy connects to an upstream forward proxy and performs an HTTP CONNECT handshake.
func dialUpstreamViaProxy(ctx context.Context, proxyURL *url.URL, targetHostPort string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	uSocket, err := dialer.DialContext(ctx, "tcp", proxyURL.Host)
	if err != nil {
		return nil, err
	}
	_ = uSocket.SetDeadline(time.Now().Add(5 * time.Second))
	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetHostPort, targetHostPort)
	if _, err := uSocket.Write([]byte(connectReq)); err != nil {
		_ = uSocket.Close()
		return nil, err
	}

	br := bufio.NewReader(uSocket)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		_ = uSocket.Close()
		return nil, fmt.Errorf("failed to read response from upstream proxy: %w", err)
	}
	_ = uSocket.SetDeadline(time.Time{})
	if resp.StatusCode != http.StatusOK {
		_ = uSocket.Close()
		return nil, fmt.Errorf("upstream proxy returned status %s", resp.Status)
	}

	if br.Buffered() > 0 {
		return &bufferedConn{
			Conn: uSocket,
			r:    io.MultiReader(br, uSocket),
		}, nil
	}
	return uSocket, nil
}

// getUpstreamProxy determines the appropriate upstream proxy URL for a target URL based on configuration and environment.
func getUpstreamProxy(cfg *config.ServerConfig, targetUrl *url.URL) (*url.URL, error) {
	if cfg == nil {
		return http.ProxyFromEnvironment(&http.Request{URL: targetUrl})
	}

	httpProxyStr := cfg.UpstreamHttpProxy
	httpsProxyStr := cfg.UpstreamHttpsProxy
	noProxyStr := cfg.UpstreamNoProxy

	var proxyStr string
	if strings.ToLower(targetUrl.Scheme) == "https" {
		proxyStr = httpsProxyStr
	} else {
		proxyStr = httpProxyStr
	}

	// If not configured in the config file, fallback to environment variables
	if proxyStr == "" {
		return http.ProxyFromEnvironment(&http.Request{URL: targetUrl})
	}

	// Respect no-proxy ignores if configured
	if noProxyStr != "" {
		hostname := strings.ToLower(targetUrl.Hostname())
		ignored := false
		for _, pattern := range strings.Split(noProxyStr, ",") {
			pattern = strings.TrimSpace(strings.ToLower(pattern))
			if pattern == "" {
				continue
			}
			if pattern == "*" {
				ignored = true
				break
			}
			if strings.Contains(pattern, "/") {
				if ip := net.ParseIP(hostname); ip != nil {
					if _, ipNet, err := net.ParseCIDR(pattern); err == nil && ipNet.Contains(ip) {
						ignored = true
						break
					}
				}
			}
			if strings.HasPrefix(pattern, ".") {
				if strings.HasSuffix(hostname, pattern) || hostname == pattern[1:] {
					ignored = true
					break
				}
			} else {
				if hostname == pattern || strings.HasSuffix(hostname, "."+pattern) {
					ignored = true
					break
				}
			}
		}
		if ignored {
			return nil, nil
		}
	}

	proxyURL, err := url.Parse(proxyStr)
	if err != nil {
		return nil, err
	}
	return proxyURL, nil
}
