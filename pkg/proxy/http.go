package proxy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"ottergate/pkg/audit"
	"ottergate/pkg/config"
	"ottergate/pkg/crypto"
	"ottergate/pkg/firewall"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	fingerprintHeadersMap = map[string]bool{
		"server": true, "via": true, "x-source": true, "x-powered-by": true, "x-generator": true,
		"cf-ray": true, "cf-cache-status": true, "x-cache": true, "x-cache-lookup": true,
		"x-drupal-cache": true, "x-varnish": true, "x-nextjs-cache": true, "x-fastly-request-id": true,
		"x-runtime": true, "x-version": true, "x-impl": true, "x-aspnet-version": true,
		"x-aspnetmvc-version": true, "microsoftofficewebserver": true, "x-powered-by-plesk": true,
		"x-pingback": true, "wp-super-cache": true, "x-ghost-version": true,
	}
)

func isHopByHop(h string) bool {
	switch h {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"proxy-connection", "te", "trailer", "transfer-encoding":
		return true
	default:
		return false
	}
}

type VirtualListener struct {
	mu     sync.Mutex
	conns  chan net.Conn
	closed bool
}

func NewVirtualListener() *VirtualListener {
	return &VirtualListener{conns: make(chan net.Conn, 1024)}
}

func (v *VirtualListener) Accept() (net.Conn, error) {
	c, ok := <-v.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

func (v *VirtualListener) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.closed {
		v.closed = true
		close(v.conns)
	}
	return nil
}

// Enqueue safely delivers an accepted connection to the virtual listener.
// It handles timeouts and recovers from closed-channel panics during shutdown.
func (v *VirtualListener) Enqueue(c net.Conn, timeout time.Duration) (err error) {
	v.mu.Lock()
	if v.closed {
		v.mu.Unlock()
		return net.ErrClosed
	}
	v.mu.Unlock()

	defer func() {
		if r := recover(); r != nil {
			err = net.ErrClosed
		}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case v.conns <- c:
		return nil
	case <-timer.C:
		return errors.New("virtual listener capacity saturated")
	}
}

func (v *VirtualListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
}

type HttpHandler struct {
	mu              sync.RWMutex
	cfg             *config.ServerConfig
	port            int
	idleTimeout     time.Duration
	server          *http.Server
	virtServer      *http.Server
	VirtualListener *VirtualListener
	circuitBreakers map[string]*ProxyCircuitBreaker
	activeConns     map[net.Conn]bool
	loopSecret      string
	stopChan        chan struct{}
	stopOnce        sync.Once
}

func NewHttpHandler(cfg *config.ServerConfig) *HttpHandler {
	port := 80
	if cfg.HttpPort != nil {
		port = *cfg.HttpPort
	}

	idle := time.Duration(0)
	if cfg.TcpIdleTimeoutMs > 0 {
		idle = time.Duration(cfg.TcpIdleTimeoutMs) * time.Millisecond
	}

	secretBytes := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, secretBytes)

	return &HttpHandler{
		cfg:             cfg,
		port:            port,
		idleTimeout:     idle,
		VirtualListener: NewVirtualListener(),
		circuitBreakers: make(map[string]*ProxyCircuitBreaker),
		activeConns:     make(map[net.Conn]bool),
		loopSecret:      hex.EncodeToString(secretBytes),
		stopChan:        make(chan struct{}),
	}
}

func (h *HttpHandler) UpdateConfig(newCfg *config.ServerConfig) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cfg = newCfg
	if newCfg.HttpPort != nil {
		h.port = *newCfg.HttpPort
	}
	if newCfg.TcpIdleTimeoutMs > 0 {
		h.idleTimeout = time.Duration(newCfg.TcpIdleTimeoutMs) * time.Millisecond
	} else {
		h.idleTimeout = 0
	}
}

func (h *HttpHandler) Start() error {
	addr := fmt.Sprintf("0.0.0.0:%d", h.port)
	h.server = &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       h.idleTimeout,
	}

	h.server.ConnState = func(conn net.Conn, state http.ConnState) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if state == http.StateNew {
			h.activeConns[conn] = true
		} else if state == http.StateClosed {
			delete(h.activeConns, conn)
		}
	}

	go func() {
		if err := h.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			audit.Logger.Error(fmt.Sprintf("HTTP Proxy server execution fault: %s", err.Error()))
		}
	}()

	virtServer := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       h.idleTimeout,
		ConnState:         h.server.ConnState,
	}
	h.virtServer = virtServer

	go func() {
		if err := virtServer.Serve(h.VirtualListener); err != nil && err != http.ErrServerClosed {
			audit.Logger.Error(fmt.Sprintf("Virtual HTTPS server execution fault: %s", err.Error()))
		}
	}()

	return nil
}

func (h *HttpHandler) Stop() error {
	h.stopOnce.Do(func() {
		close(h.stopChan)
	})
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.server != nil {
		_ = h.server.Close()
	}
	if h.virtServer != nil {
		_ = h.virtServer.Close()
	}
	_ = h.VirtualListener.Close()

	for conn := range h.activeConns {
		_ = conn.Close()
	}

	return nil
}

func (h *HttpHandler) getCircuitBreaker(upstreamHost string) *ProxyCircuitBreaker {
	h.mu.Lock()
	defer h.mu.Unlock()

	cb, ok := h.circuitBreakers[upstreamHost]
	if !ok {
		if len(h.circuitBreakers) >= 10000 {
			for k := range h.circuitBreakers {
				delete(h.circuitBreakers, k)
				break
			}
		}
		cb = NewProxyCircuitBreaker(upstreamHost)
		h.circuitBreakers[upstreamHost] = cb
	}
	return cb
}

func (h *HttpHandler) normalizeUrlPath(urlStr string) string {
	return strings.TrimSuffix(urlStr, "?")
}

func (h *HttpHandler) generateLoopToken(urlStr string) string {
	target := h.normalizeUrlPath(urlStr)
	window := time.Now().Unix() / 60
	mac := hmac.New(sha256.New, []byte(h.loopSecret))
	mac.Write([]byte(fmt.Sprintf("%s:%d", target, window)))
	return hex.EncodeToString(mac.Sum(nil))
}

func (h *HttpHandler) verifyLoopToken(token string, urlStr string) bool {
	target := h.normalizeUrlPath(urlStr)
	window := time.Now().Unix() / 60

	mac0 := hmac.New(sha256.New, []byte(h.loopSecret))
	mac0.Write([]byte(fmt.Sprintf("%s:%d", target, window)))
	token0 := hex.EncodeToString(mac0.Sum(nil))

	mac1 := hmac.New(sha256.New, []byte(h.loopSecret))
	mac1.Write([]byte(fmt.Sprintf("%s:%d", target, window-1)))
	token1 := hex.EncodeToString(mac1.Sum(nil))

	return hmac.Equal([]byte(token), []byte(token0)) || hmac.Equal([]byte(token), []byte(token1))
}

func (h *HttpHandler) validateTargetFirewall(targetUrl string, cfg *config.ServerConfig) ([]string, error) {
	parsed, err := url.Parse(targetUrl)
	if err != nil {
		return nil, err
	}

	host := parsed.Hostname()
	isLiteralIp := net.ParseIP(host) != nil

	fw := cfg.Firewall

	if fw != nil && !isLiteralIp {
		if firewall.Engine.EvaluateDomain(host, fw) == "DENY" {
			return nil, fmt.Errorf("Domain Blocked: '%s'", host)
		}
	}

	var targetIps []string
	if isLiteralIp {
		targetIps = []string{host}
	} else {
		ips, err := resolveHost(host, cfg)
		if err != nil {
			return nil, fmt.Errorf("Resolution Fault: '%s'", host)
		}
		targetIps = ips
	}

	if len(targetIps) == 0 {
		return nil, fmt.Errorf("NXDOMAIN: '%s'", host)
	}

	if err := validateTargetIps(targetIps, cfg); err != nil {
		return nil, err
	}

	return targetIps, nil
}

func injectDecryptedHeaders(dst map[string]string, headers map[string]string) {
	for k, v := range headers {
		decrypted, err := crypto.DecryptSecret(v)
		if err == nil {
			sanitized, err2 := sanitizeHeader(decrypted)
			if err2 == nil {
				dst[k] = sanitized
			}
		}
	}
}

func matchAndInjectUrlRules(dst map[string]string, rules []config.UrlRule, targetPath, reqUrl string) {
	for _, rule := range rules {
		if rule.Path != "" && (rule.Path == "*" || strings.HasPrefix(targetPath, rule.Path) || strings.HasPrefix(reqUrl, rule.Path)) {
			injectDecryptedHeaders(dst, rule.Headers)
		}
	}
}

func sanitizeHeader(value string) (string, error) {
	if len(value) > 8192 {
		return "", errors.New("header value too long")
	}
	for _, r := range value {
		if r == '\r' || r == '\n' || r == '\t' {
			return "", errors.New("contains CR/LF/HT")
		}
		if r < 32 || r == 127 {
			return "", errors.New("contains control characters")
		}
	}
	return value, nil
}

func (h *HttpHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	clientIp, _, _ := net.SplitHostPort(r.RemoteAddr)

	h.mu.RLock()
	currCfg := h.cfg
	h.mu.RUnlock()

	effCfg := config.GetEffectiveConfig(currCfg, clientIp)

	providedLoopToken := r.Header.Get("X-Ottergate-Loop")
	reqUrl := ""
	if r.URL != nil {
		reqUrl = r.URL.Path
		if r.URL.RawQuery != "" {
			reqUrl += "?" + r.URL.RawQuery
		}
	} else {
		reqUrl = r.RequestURI
	}

	if providedLoopToken != "" {
		if h.verifyLoopToken(providedLoopToken, reqUrl) {
			audit.Logger.HTTP(clientIp, r.Method, r.Host, reqUrl, 508, "Routing Loop Detected")
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusLoopDetected)
			_, _ = w.Write([]byte("<h1>508 Loop Detected</h1>"))
			return
		}
	}

	if r.Method == "CONNECT" {
		h.handleConnect(w, r, effCfg)
		return
	}

	h.handleRequest(w, r, effCfg)
}

func (h *HttpHandler) handleConnect(w http.ResponseWriter, r *http.Request, cfg *config.ServerConfig) {
	defer func() {
		if rec := recover(); rec != nil {
			audit.Logger.Error(fmt.Sprintf("HTTP handleConnect panic recovered: %v", rec))
		}
	}()
	clientIp, _, _ := net.SplitHostPort(r.RemoteAddr)
	targetUrl := r.RequestURI
	if targetUrl == "" && r.URL != nil {
		targetUrl = r.URL.Host
		if targetUrl == "" {
			targetUrl = r.Host
		}
	}

	host, portStr, err := net.SplitHostPort(targetUrl)
	if err != nil {
		host = targetUrl
		portStr = "443"
	}

	pNum, pErr := strconv.Atoi(portStr)
	if pErr != nil || pNum < 1 || pNum > 65535 {
		audit.Logger.HTTP(clientIp, "CONNECT", host, ":"+portStr, 400, "Invalid Target Port")
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	targetHostPort := net.JoinHostPort(host, portStr)
	targetIpCandidate := host
	if ips, rerr := resolveHost(host, cfg); rerr == nil && len(ips) > 0 {
		targetIpCandidate = ips[0]
	}
	if isCrossClientBlocked(clientIp, targetIpCandidate, cfg) {
		audit.Logger.HTTP(clientIp, "CONNECT", host, ":"+portStr, 403, "Blocked: Client Isolation Policy Violation")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("403 Forbidden: Client Isolation Policy Violation\n"))
		return
	}

	validatedIps, err := h.validateTargetFirewall(fmt.Sprintf("https://%s", targetHostPort), cfg)
	if err != nil {
		audit.Logger.HTTP(clientIp, "CONNECT", host, ":"+portStr, 403, "Blocked by Firewall: "+err.Error())
		w.WriteHeader(http.StatusForbidden)
		return
	}

	if isControlPlaneTarget(pNum, validatedIps, clientIp, cfg) {
		audit.Logger.HTTP(clientIp, "CONNECT", host, ":"+portStr, 403, "Blocked: Prohibited access to Control Plane port")
		w.WriteHeader(http.StatusForbidden)
		return
	}

	if len(validatedIps) == 0 {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	targetIp := validatedIps[0]

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	clientSocket, _, err := hijacker.Hijack()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer clientSocket.Close()

	var srvSocket net.Conn
	tunnelEstablished := false

	tryTunnel := func() error {
		audit.Logger.HTTP(clientIp, "CONNECT", host, ":"+portStr, 200, "TCP Tunnel Established -> "+targetIp)

		if h.idleTimeout > 0 {
			_ = clientSocket.SetDeadline(time.Now().Add(h.idleTimeout))
		} else {
			_ = clientSocket.SetDeadline(time.Time{})
		}

		targetUrlForProxy := &url.URL{
			Scheme: "https",
			Host:   targetHostPort,
		}
		proxyURL, err := getUpstreamProxy(cfg, targetUrlForProxy)

		var uSocket net.Conn
		if err == nil && proxyURL != nil {
			uSocket, err = dialUpstreamViaProxy(r.Context(), proxyURL, targetHostPort)
			if err != nil {
				return err
			}
		} else {
			dialAddr := net.JoinHostPort(targetIp, portStr)
			dialer := net.Dialer{Timeout: 5 * time.Second}
			uSocket, err = dialer.DialContext(r.Context(), "tcp", dialAddr)
			if err != nil {
				return err
			}
		}
		srvSocket = uSocket

		if h.idleTimeout > 0 {
			_ = srvSocket.SetDeadline(time.Now().Add(h.idleTimeout))
		} else {
			_ = srvSocket.SetDeadline(time.Time{})
		}

		if _, err := clientSocket.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return err
		}
		tunnelEstablished = true

		return duplexCopy(srvSocket, clientSocket, h.idleTimeout)
	}

	if err := tryTunnel(); err != nil {
		if !tunnelEstablished {
			audit.Logger.HTTP(clientIp, "CONNECT", host, ":"+portStr, 502, "Upstream Connection Failed: "+err.Error())
			_, _ = clientSocket.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		}
	}
	if srvSocket != nil {
		srvSocket.Close()
	}
}

func (h *HttpHandler) handleRequest(w http.ResponseWriter, r *http.Request, cfg *config.ServerConfig) {
	defer func() {
		if rec := recover(); rec != nil {
			audit.Logger.Error(fmt.Sprintf("HTTP handleRequest panic recovered: %v", rec))
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("500 Internal Server Error\n"))
		}
	}()
	clientIp, _, _ := net.SplitHostPort(r.RemoteAddr)
	reqMethod := r.Method
	reqUrl := r.RequestURI
	if reqUrl == "" && r.URL != nil {
		reqUrl = r.URL.RequestURI()
		if reqUrl == "" {
			reqUrl = r.URL.Path
		}
	}
	reqPath := reqUrl
	if r.URL != nil && r.URL.Path != "" {
		reqPath = r.URL.Path
	} else if u, err := url.Parse(reqUrl); err == nil && u.Path != "" {
		reqPath = u.Path
	}

	rawHost := r.Host
	hostname := cleanHostname(rawHost)

	if hostname == "" {
		audit.Logger.HTTP(clientIp, reqMethod, "UNKNOWN", reqUrl, 400, "Missing Host Header")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("Bad Request"))
		return
	}

	hostConfig, ok := findHostConfig(cfg, hostname)

	if ok {
		if hostConfig.Redirect != nil && hostConfig.Redirect.Enabled {
			redirect := hostConfig.Redirect
			_, err := h.validateTargetFirewall(redirect.Target, cfg)
			if err != nil {
				audit.Logger.HTTP(clientIp, reqMethod, hostname, reqUrl, 403, "Blocked by L3 Firewall")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			audit.Logger.HTTP(clientIp, reqMethod, hostname, reqUrl, redirect.Code, redirect.Target)
			w.Header().Set("Location", redirect.Target)
			w.WriteHeader(redirect.Code)
			return
		}

		if hostConfig.HttpProxy != nil && hostConfig.HttpProxy.Enabled {
			effectiveUpstream := hostConfig.HttpProxy.Upstream
			for _, rule := range hostConfig.HttpProxy.UrlRules {
				if rule.Path != "" && (rule.Path == "*" || strings.HasPrefix(reqPath, rule.Path) || strings.HasPrefix(reqUrl, rule.Path)) {
					if rule.Upstream != "" {
						effectiveUpstream = rule.Upstream
						break
					}
				}
			}

			if effectiveUpstream != "" {
				upstreamBase, err := url.Parse(effectiveUpstream)
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}

				validatedIps, err := h.validateTargetFirewall(upstreamBase.String(), cfg)
				if err != nil {
					audit.Logger.HTTP(clientIp, reqMethod, hostname, reqUrl, 403, "Blocked by L3 Firewall")
					w.WriteHeader(http.StatusForbidden)
					return
				}

				if len(validatedIps) == 0 {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				targetIp := validatedIps[0]
				if isCrossClientBlocked(clientIp, targetIp, cfg) {
					audit.Logger.HTTP(clientIp, reqMethod, hostname, reqUrl, 403, "Blocked: Client Isolation Policy Violation")
					w.Header().Set("Content-Type", "text/plain; charset=utf-8")
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte("403 Forbidden: Client Isolation Policy Violation\n"))
					return
				}

				targetUrl, _ := url.Parse(upstreamBase.String())
				parsedPath, err := url.Parse(reqUrl)
				if err == nil {
					// Preserve escaped path segments while retaining the decoded path
					// for existing URL rule matching and validation.
					if upstreamBase.Path != "" && upstreamBase.Path != "/" {
						basePath := strings.TrimSuffix(upstreamBase.Path, "/")
						baseEscaped := upstreamBase.EscapedPath()
						if strings.HasSuffix(upstreamBase.Path, "/") {
							if strings.HasSuffix(baseEscaped, "/") {
								baseEscaped = strings.TrimSuffix(baseEscaped, "/")
							} else if strings.HasSuffix(strings.ToLower(baseEscaped), "%2f") {
								baseEscaped = baseEscaped[:len(baseEscaped)-3]
							}
						}
						targetUrl.Path = basePath + parsedPath.Path
						targetUrl.RawPath = baseEscaped + parsedPath.EscapedPath()
					} else {
						targetUrl.Path = parsedPath.Path
						targetUrl.RawPath = parsedPath.EscapedPath()
					}
					targetUrl.RawQuery = parsedPath.RawQuery
					targetUrl.ForceQuery = parsedPath.ForceQuery
				}
				if targetUrl.Path == "" {
					targetUrl.Path = "/"
				}

				customReqHeaders := make(map[string]string)
				customResHeaders := make(map[string]string)

				if len(cfg.ClientHeaders) > 0 {
					injectDecryptedHeaders(customReqHeaders, cfg.ClientHeaders)
				}
				injectDecryptedHeaders(customReqHeaders, hostConfig.HttpProxy.Headers)
				matchAndInjectUrlRules(customReqHeaders, hostConfig.HttpProxy.UrlRules, targetUrl.Path, reqUrl)

				customResHeaders["X-Proxy"] = "ottergate"
				customResHeaders["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
				customResHeaders["X-Content-Type-Options"] = "nosniff"
				customResHeaders["X-Frame-Options"] = "DENY"
				customResHeaders["X-XSS-Protection"] = "1; mode=block"

				maxBodyBytes := hostConfig.HttpProxy.MaxRequestBodyBytes

				var clientTlsConfig *tls.Config
				if hostConfig.HttpProxy.ClientTls != nil {
					tlsCfg, err := crypto.LoadClientTlsConfig(hostConfig.HttpProxy.ClientTls)
					if err != nil {
						audit.Logger.Error(fmt.Sprintf("Client TLS initialization for host proxy %s bypassed: %s", r.Host, err.Error()))
					} else {
						clientTlsConfig = tlsCfg
					}
				}

				h.doHttpProxy(
					w, r,
					targetUrl, targetIp,
					upstreamBase.Hostname(),
					clientIp,
					h.getCircuitBreaker(upstreamBase.Hostname()),
					targetUrl.String(),
					customReqHeaders, customResHeaders,
					maxBodyBytes,
					clientTlsConfig,
					hostConfig.HttpProxy.ForwardRequestBody,
					hostConfig.HttpProxy.UpstreamHost,
					cfg,
				)
				return
			}
		}
	}

	var targetUrl *url.URL
	if strings.HasPrefix(reqUrl, "http://") || strings.HasPrefix(reqUrl, "https://") {
		var parseErr error
		targetUrl, parseErr = url.Parse(reqUrl)
		if parseErr != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if targetUrl.Hostname() != "" && !strings.EqualFold(targetUrl.Hostname(), hostname) {
			audit.Logger.HTTP(clientIp, reqMethod, hostname, reqUrl, 400, "Host header mismatch with request URI")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("Bad Request: Host header mismatch with request URI"))
			return
		}
	} else {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		var parseErr error
		targetUrl, parseErr = url.Parse(scheme + "://" + rawHost + reqUrl)
		if parseErr != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if targetUrl.Path == "" {
			targetUrl.Path = "/"
		}
	}

	destPort := targetUrl.Port()
	if destPort == "" {
		if targetUrl.Scheme == "https" {
			destPort = "443"
		} else {
			destPort = "80"
		}
	}

	targetIpCandidate := hostname
	if ips, rerr := resolveHost(hostname, cfg); rerr == nil && len(ips) > 0 {
		targetIpCandidate = ips[0]
	}

	if isCrossClientBlocked(clientIp, targetIpCandidate, cfg) {
		audit.Logger.HTTP(clientIp, reqMethod, hostname, reqUrl, 403, "Blocked: Client Isolation Policy Violation")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("403 Forbidden: Client Isolation Policy Violation\n"))
		return
	}

	validatedIps, err := h.validateTargetFirewall(targetUrl.String(), cfg)
	if err != nil {
		audit.Logger.HTTP(clientIp, reqMethod, hostname, reqUrl, 403, "Blocked by Security Firewall: "+err.Error())
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("403 Forbidden: Blocked by Security Firewall\n"))
		return
	}

	destPortNum, _ := strconv.Atoi(destPort)
	if isControlPlaneTarget(destPortNum, validatedIps, clientIp, cfg) {
		audit.Logger.HTTP(clientIp, reqMethod, hostname, reqUrl, 403, "Blocked: Prohibited access to Control Plane port")
		w.WriteHeader(http.StatusForbidden)
		return
	}

	if len(validatedIps) == 0 {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	targetIp := validatedIps[0]

	customReqHeaders := make(map[string]string)
	if len(cfg.ClientHeaders) > 0 {
		injectDecryptedHeaders(customReqHeaders, cfg.ClientHeaders)
	}
	if starHost, ok := cfg.Hosts["*"]; ok && starHost.HttpProxy != nil {
		injectDecryptedHeaders(customReqHeaders, starHost.HttpProxy.Headers)
		matchAndInjectUrlRules(customReqHeaders, starHost.HttpProxy.UrlRules, targetUrl.Path, reqUrl)
	}

	h.doHttpProxy(
		w, r,
		targetUrl, targetIp,
		hostname,
		clientIp,
		h.getCircuitBreaker(hostname),
		targetIp,
		customReqHeaders, nil,
		0,
		nil,
		true,
		"",
		cfg,
	)
}

func (h *HttpHandler) doHttpProxy(
	w http.ResponseWriter, r *http.Request,
	targetUrl *url.URL, targetIp string,
	hostname string,
	clientIp string,
	breaker *ProxyCircuitBreaker,
	auditUrl string,
	customReqHeaders map[string]string,
	customResHeaders map[string]string,
	maxBodyBytes int64,
	clientTls *tls.Config,
	forwardBody bool,
	upstreamHost string,
	cfg *config.ServerConfig,
) {
	reqUrl := targetUrl.Path
	if targetUrl.RawQuery != "" {
		reqUrl += "?" + targetUrl.RawQuery
	}
	loopToken := h.generateLoopToken(reqUrl)

	var bodyBytes []byte
	if forwardBody && r.Method != "GET" && r.Method != "HEAD" && r.Body != nil {
		if maxBodyBytes > 0 && r.ContentLength > maxBodyBytes {
			audit.Logger.HTTP(clientIp, r.Method, hostname, reqUrl, 413, "Payload exceeds maxRequestBodyBytes")
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = w.Write([]byte("<h1>413 Payload Too Large</h1>"))
			return
		}
		var err error
		if maxBodyBytes > 0 {
			bodyBytes, err = io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
			if err == nil && int64(len(bodyBytes)) > maxBodyBytes {
				audit.Logger.HTTP(clientIp, r.Method, hostname, reqUrl, 413, "Payload exceeds maxRequestBodyBytes")
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				_, _ = w.Write([]byte("<h1>413 Payload Too Large</h1>"))
				return
			}
		} else {
			const defaultMaxBufferBytes = 64 * 1024 * 1024
			bodyBytes, err = io.ReadAll(io.LimitReader(r.Body, defaultMaxBufferBytes+1))
			if err == nil && int64(len(bodyBytes)) > defaultMaxBufferBytes {
				audit.Logger.HTTP(clientIp, r.Method, hostname, reqUrl, 413, "Payload exceeds safety buffer limit (64MB)")
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				_, _ = w.Write([]byte("<h1>413 Payload Too Large</h1>"))
				return
			}
		}
		if err != nil {
			h.handleHttpFault(err, clientIp, r.Method, hostname, reqUrl, w)
			return
		}
	}

	headersSent := false
	executeProxy := func() error {
		var bodyReader io.Reader
		if bodyBytes != nil {
			bodyReader = bytes.NewReader(bodyBytes)
		}

		destPort := targetUrl.Port()
		if destPort == "" {
			if targetUrl.Scheme == "https" {
				destPort = "443"
			} else {
				destPort = "80"
			}
		}

		dialAddr := net.JoinHostPort(targetIp, destPort)

		proxyURL, err := getUpstreamProxy(cfg, targetUrl)
		transport := &http.Transport{
			Proxy: func(req *http.Request) (*url.URL, error) {
				return proxyURL, nil
			},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialer := net.Dialer{Timeout: 5 * time.Second}
				if proxyURL != nil {
					return dialer.DialContext(ctx, network, addr)
				}
				return dialer.DialContext(ctx, network, dialAddr)
			},
			IdleConnTimeout: h.idleTimeout,
		}
		defer transport.CloseIdleConnections()

		if targetUrl.Scheme == "https" {
			if clientTls == nil {
				clientTls = &tls.Config{}
			}
			if clientTls.ServerName == "" {
				clientTls.ServerName = hostname
			}
			if clientTls.MinVersion == 0 {
				clientTls.MinVersion = tls.VersionTLS12
			}
			transport.TLSClientConfig = clientTls
		}

		client := &http.Client{
			Transport: transport,
			Timeout:   0,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetUrl.String(), bodyReader)
		if err != nil {
			return err
		}

		if bodyBytes != nil {
			upReq.ContentLength = int64(len(bodyBytes))
			upReq.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(bodyBytes)), nil
			}
		} else if r.Method != "GET" && r.Method != "HEAD" {
			upReq.ContentLength = 0
		}

		isWebSocketUpgrade := strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
		connHops := make(map[string]bool)
		for _, v := range r.Header["Connection"] {
			for _, token := range strings.Split(v, ",") {
				if t := strings.ToLower(strings.TrimSpace(token)); t != "" {
					if isWebSocketUpgrade && (t == "upgrade" || t == "websocket") {
						continue
					}
					connHops[t] = true
				}
			}
		}

		for k, vv := range r.Header {
			lowerK := strings.ToLower(k)
			if !isWebSocketUpgrade && lowerK == "upgrade" {
				continue
			}
			if isHopByHop(lowerK) || lowerK == "content-length" || connHops[lowerK] {
				if lowerK == "te" && len(vv) == 1 && strings.EqualFold(vv[0], "trailers") {
					upReq.Header[k] = vv
				}
				continue
			}
			upReq.Header[k] = vv
		}

		// Override only the HTTP authority, never the upstream destination or TLS configuration.
		upReq.Host = targetUrl.Host
		if upstreamHost != "" {
			upReq.Host = upstreamHost
		}
		upReq.Header.Set("Host", upReq.Host)
		upReq.Header.Set("X-Ottergate-Loop", loopToken)

		if forwardBody && r.Method != "GET" && r.Method != "HEAD" {
			upReq.Header.Set("X-Body-Forwarded", "true")
			if bodyBytes != nil {
				upReq.Header.Set("X-Body-Size", fmt.Sprintf("%d", len(bodyBytes)))
			}
		}

		if isWebSocketUpgrade {
			upReq.Header.Set("Connection", "Upgrade")
			upReq.Header.Set("Upgrade", "websocket")
		}

		for k, v := range customReqHeaders {
			upReq.Header.Set(k, v)
		}

		resp, err := client.Do(upReq)
		if err != nil {
			return err
		}
		defer resp.Body.Close()

		respConnHops := make(map[string]bool)
		for _, v := range resp.Header["Connection"] {
			for _, token := range strings.Split(v, ",") {
				if t := strings.ToLower(strings.TrimSpace(token)); t != "" {
					if isWebSocketUpgrade && (t == "upgrade" || t == "websocket") {
						continue
					}
					respConnHops[t] = true
				}
			}
		}

		for k, vv := range resp.Header {
			lowerK := strings.ToLower(k)
			if isHopByHop(lowerK) || fingerprintHeadersMap[lowerK] || respConnHops[lowerK] {
				continue
			}
			w.Header()[k] = vv
		}

		for k, v := range customResHeaders {
			w.Header().Set(k, v)
		}

		headersSent = true
		w.WriteHeader(resp.StatusCode)
		audit.Logger.HTTP(clientIp, r.Method, hostname, targetUrl.Path, resp.StatusCode, auditUrl)

		if isWebSocketUpgrade && resp.StatusCode == http.StatusSwitchingProtocols {
			if rwc, ok := resp.Body.(io.ReadWriteCloser); ok {
				if hijacker, ok := w.(http.Hijacker); ok {
					clientConn, rw, err := hijacker.Hijack()
					if err == nil {
						defer clientConn.Close()
						if h.idleTimeout > 0 {
							_ = clientConn.SetDeadline(time.Now().Add(h.idleTimeout))
						} else {
							_ = clientConn.SetDeadline(time.Time{})
						}
						var clientReader io.Reader = clientConn
						if rw != nil && rw.Reader.Buffered() > 0 {
							clientReader = io.MultiReader(io.LimitReader(rw.Reader, int64(rw.Reader.Buffered())), clientConn)
						}
						var wg sync.WaitGroup
						wg.Add(2)
						go func() {
							defer func() {
								if r := recover(); r != nil {
									audit.Logger.Error(fmt.Sprintf("HTTP websocket copy client->upstream panic: %v", r))
								}
								wg.Done()
							}()
							_, _ = io.Copy(rwc, clientReader)
							if cw, ok := rwc.(interface{ CloseWrite() error }); ok {
								_ = cw.CloseWrite()
							}
						}()
						go func() {
							defer func() {
								if r := recover(); r != nil {
									audit.Logger.Error(fmt.Sprintf("HTTP websocket copy upstream->client panic: %v", r))
								}
								wg.Done()
							}()
							_, _ = io.Copy(clientConn, rwc)
							if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
								_ = cw.CloseWrite()
							}
						}()
						wg.Wait()
						return nil
					}
				}
			}
		}

		flusher, isFlusher := w.(http.Flusher)
		buf := make([]byte, 4096)
		for {
			n, readErr := resp.Body.Read(buf)
			if n > 0 {
				if _, writeErr := w.Write(buf[:n]); writeErr != nil {
					// Client disconnected during body streaming; not an upstream circuit failure
					return nil
				}
				if isFlusher {
					flusher.Flush()
				}
			}
			if readErr != nil {
				if readErr != io.EOF {
					return readErr
				}
				break
			}
		}
		return nil
	}

	err := breaker.Execute(executeProxy)
	if err != nil {
		if !headersSent {
			h.handleHttpFault(err, clientIp, r.Method, hostname, reqUrl, w)
		} else {
			audit.Logger.HTTP(clientIp, r.Method, hostname, reqUrl, 502, "Upstream stream interrupted: "+err.Error())
		}
	}
}

func (h *HttpHandler) handleHttpFault(err error, clientIp string, reqMethod string, hostname string, reqUrl string, w http.ResponseWriter) {
	message := err.Error()

	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("Connection", "close")

	if strings.Contains(message, "Target Offline (Circuit Breaker OPEN)") {
		audit.Logger.HTTP(clientIp, reqMethod, hostname, reqUrl, 503, "Circuit Breaker OPEN")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("<h1>503 Service Unavailable (Circuit Broken)</h1>"))
		return
	}

	if strings.Contains(message, "Domain Blocked") || strings.Contains(message, "Restricted IP") || strings.Contains(message, "IP Blocked") || strings.Contains(message, "Resolution Fault") {
		audit.Logger.HTTP(clientIp, reqMethod, hostname, reqUrl, 403, "Blocked for Security (SSRF/Firewall)")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<h1>403 Forbidden</h1>"))
		return
	}

	if strings.Contains(message, "timeout") {
		audit.Logger.HTTP(clientIp, reqMethod, hostname, reqUrl, 504, "Upstream Gateway Timeout")
		w.WriteHeader(http.StatusGatewayTimeout)
		_, _ = w.Write([]byte("<h1>504 Gateway Timeout</h1>"))
		return
	}

	audit.Logger.HTTP(clientIp, reqMethod, hostname, reqUrl, 502, "Upstream Offline/Fault")
	w.WriteHeader(http.StatusBadGateway)
	_, _ = w.Write([]byte("<h1>502 Bad Gateway</h1>"))
}
