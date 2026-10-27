package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"ottergate/pkg/audit"
	"ottergate/pkg/config"
)

func TestNewHttpHandlerAndUpdates(t *testing.T) {
	cfg := &config.ServerConfig{
		Port:             53,
		FallbackDns:      "1.1.1.1",
		TcpIdleTimeoutMs: 15000,
	}

	handler := NewHttpHandler(cfg)

	if handler.port != 80 { // default HttpPort if nil
		t.Errorf("expected default HttpPort 80, got %d", handler.port)
	}
	if handler.idleTimeout != 15*time.Second {
		t.Errorf("expected idleTimeout 15s, got %v", handler.idleTimeout)
	}

	// Update configuration
	newPort := 8082
	newCfg := &config.ServerConfig{
		HttpPort:         &newPort,
		TcpIdleTimeoutMs: 30000,
	}

	handler.UpdateConfig(newCfg)

	if handler.port != 8082 {
		t.Errorf("expected updated port 8082, got %d", handler.port)
	}
	if handler.idleTimeout != 30*time.Second {
		t.Errorf("expected idleTimeout 30s, got %v", handler.idleTimeout)
	}

	// Update configuration with 0 for unlimited
	cfgUnlimited := &config.ServerConfig{
		TcpIdleTimeoutMs: 0,
	}
	handler.UpdateConfig(cfgUnlimited)
	if handler.idleTimeout != 0 {
		t.Errorf("expected idleTimeout 0 (unlimited), got %v", handler.idleTimeout)
	}
}

func TestSanitizeHeader(t *testing.T) {
	// 1. Valid header
	val, err := sanitizeHeader("valid-header-value")
	if err != nil || val != "valid-header-value" {
		t.Errorf("expected valid header to pass, got: %v", err)
	}

	// 2. CRLF injection check
	_, errLf := sanitizeHeader("header\nvalue")
	if errLf == nil {
		t.Error("expected error for header containing LF")
	}

	_, errCr := sanitizeHeader("header\rvalue")
	if errCr == nil {
		t.Error("expected error for header containing CR")
	}

	_, errTab := sanitizeHeader("header\tvalue")
	if errTab == nil {
		t.Error("expected error for header containing tab")
	}

	// 3. Control character check
	_, errCtrl := sanitizeHeader("header" + string(rune(0x07)) + "value")
	if errCtrl == nil {
		t.Error("expected error for header containing control character BEL")
	}

	// 4. Overlong header check
	overlong := strings.Repeat("a", 8193)
	_, errLong := sanitizeHeader(overlong)
	if errLong == nil {
		t.Error("expected error for overlong header value")
	}
}

func TestHttpProxyPostWithBodyAndQueryParams(t *testing.T) {
	var receivedBody []byte
	var receivedContentLength int64
	var receivedTransferEncoding []string
	var receivedURL string
	var receivedHost string

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedBody, _ = io.ReadAll(r.Body)
		receivedContentLength = r.ContentLength
		receivedTransferEncoding = r.TransferEncoding
		receivedURL = r.URL.String()
		receivedHost = r.Host

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer backend.Close()

	cfg := &config.ServerConfig{
		Firewall: &config.FirewallConfig{
			DefaultPolicy: "allow",
			AllowlistIps:  []string{"127.0.0.1"},
		},
		Hosts: map[string]config.HostConfig{
			"agent.operations": {
				Records: []config.DnsRecord{
					{Type: "A", Address: "127.0.0.1"},
				},
				HttpProxy: &config.HttpProxyConfig{
					Enabled:             true,
					Upstream:            backend.URL,
					ForwardRequestBody:  true,
					MaxRequestBodyBytes: 1048576,
				},
			},
		},
	}

	handler := NewHttpHandler(cfg)

	// 1. Test POST with body and query params
	bodyPayload := `{"model":"test","messages":[{"role":"user","content":"hello"}]}`
	req, _ := http.NewRequest("POST", "http://agent.operations/v1/chat/completions?stream=true", bytes.NewBufferString(bodyPayload))
	req.RequestURI = "/v1/chat/completions?stream=true"
	req.Host = "agent.operations"
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Length", fmt.Sprintf("%d", len(bodyPayload)))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	res := rec.Result()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", res.StatusCode)
	}

	if string(receivedBody) != bodyPayload {
		t.Errorf("expected body %q, got %q", bodyPayload, string(receivedBody))
	}

	if receivedContentLength != int64(len(bodyPayload)) {
		t.Errorf("expected Content-Length %d, got %d", len(bodyPayload), receivedContentLength)
	}

	if len(receivedTransferEncoding) > 0 {
		t.Errorf("expected no chunked transfer encoding, got %v", receivedTransferEncoding)
	}

	if receivedURL != "/v1/chat/completions?stream=true" {
		t.Errorf("expected URL '/v1/chat/completions?stream=true', got %q", receivedURL)
	}

	// 2. Test payload exceeding maxRequestBodyBytes returns 413
	cfg.Hosts["agent.operations"].HttpProxy.MaxRequestBodyBytes = 10
	largeBody := "this is a very long body exceeding 10 bytes"
	reqLarge, _ := http.NewRequest("POST", "http://agent.operations/v1/test", bytes.NewBufferString(largeBody))
	reqLarge.RequestURI = "/v1/test"
	reqLarge.Host = "agent.operations"
	reqLarge.RemoteAddr = "127.0.0.1:54321"
	reqLarge.Header.Set("Content-Length", fmt.Sprintf("%d", len(largeBody)))

	recLarge := httptest.NewRecorder()
	handler.ServeHTTP(recLarge, reqLarge)

	if recLarge.Result().StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("expected 413 Payload Too Large, got %d", recLarge.Result().StatusCode)
	}

	_ = receivedHost
}

func TestHttpProxySecurityProtections(t *testing.T) {
	cfg := &config.ServerConfig{
		Firewall: &config.FirewallConfig{
			DefaultPolicy:    "deny",
			AllowlistDomains: []string{"*.openai.com"},
			BlocklistDomains: []string{"malicious.example"},
			AllowlistRanges:  []string{"0.0.0.0/0"},
			BlocklistRanges: []string{
				"10.0.0.0/8",
				"127.0.0.0/8",
				"169.254.0.0/16",
			},
			BlocklistIps: []string{
				"169.254.169.254",
			},
		},
		ControlPlane: &config.ControlPlaneConfig{
			Port: 8080,
		},
		Hosts: map[string]config.HostConfig{},
	}

	handler := NewHttpHandler(cfg)

	// 1. Loop detection returns 508 Loop Detected
	loopUrl := "/v1/test-loop"
	loopToken := handler.generateLoopToken(loopUrl)
	reqLoop, _ := http.NewRequest("GET", "http://api.openai.com"+loopUrl, nil)
	reqLoop.RequestURI = loopUrl
	reqLoop.Host = "api.openai.com"
	reqLoop.RemoteAddr = "172.20.0.53:12345" // Arriving from proxy interface itself!
	reqLoop.Header.Set("X-Ottergate-Loop", loopToken)

	recLoop := httptest.NewRecorder()
	handler.ServeHTTP(recLoop, reqLoop)

	if recLoop.Result().StatusCode != http.StatusLoopDetected {
		t.Errorf("expected 508 Loop Detected, got %d", recLoop.Result().StatusCode)
	}

	// 2. Host-header mismatch / Host-splitting attempt returns 400 Bad Request
	reqMismatch, _ := http.NewRequest("GET", "http://malicious.example/v1/test", nil)
	reqMismatch.RequestURI = "http://malicious.example/v1/test"
	reqMismatch.Host = "api.openai.com" // Host header spoofing
	reqMismatch.RemoteAddr = "172.20.0.100:12345"

	recMismatch := httptest.NewRecorder()
	handler.ServeHTTP(recMismatch, reqMismatch)

	if recMismatch.Result().StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 Bad Request on host mismatch, got %d", recMismatch.Result().StatusCode)
	}

	// 3. Prohibited access to Control Plane port returns 403 Forbidden
	reqCp, _ := http.NewRequest("CONNECT", "http://127.0.0.1:8080", nil)
	reqCp.RequestURI = "127.0.0.1:8080"
	reqCp.RemoteAddr = "172.20.0.100:12345"

	recCp := httptest.NewRecorder()
	handler.ServeHTTP(recCp, reqCp)

	if recCp.Result().StatusCode != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden for CONNECT to control plane port, got %d", recCp.Result().StatusCode)
	}

	// 4. SSRF request targeting cloud metadata returns 403 Forbidden
	reqMetadata, _ := http.NewRequest("GET", "http://169.254.169.254/latest/meta-data", nil)
	reqMetadata.RequestURI = "/latest/meta-data"
	reqMetadata.Host = "169.254.169.254"
	reqMetadata.RemoteAddr = "172.20.0.100:12345"

	recMetadata := httptest.NewRecorder()
	handler.ServeHTTP(recMetadata, reqMetadata)

	if recMetadata.Result().StatusCode != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden for SSRF to cloud metadata, got %d", recMetadata.Result().StatusCode)
	}
}

func TestClientIsolation(t *testing.T) {
	cfg := &config.ServerConfig{
		Port: 53,
		Firewall: &config.FirewallConfig{
			DefaultPolicy: "allow",
		},
	}
	handler := NewHttpHandler(cfg)

	// Register client B in GlobalClientRegistry
	audit.GlobalClientRegistry.RecordClientActivity("172.20.0.99", false, time.Now())

	// Client A (172.20.0.10) attempts to access Client B (172.20.0.99)
	req, _ := http.NewRequest("GET", "http://172.20.0.99/api/data", nil)
	req.RequestURI = "/api/data"
	req.Host = "172.20.0.99"
	req.RemoteAddr = "172.20.0.10:54321"

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Result().StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on cross-client lateral access, got %d", rec.Result().StatusCode)
	}
}

func TestUrlRuleHeaderInjection(t *testing.T) {
	var receivedAuthHeader string
	var receivedCustomHeader string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuthHeader = r.Header.Get("Authorization")
		receivedCustomHeader = r.Header.Get("X-Custom-Env")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer ts.Close()

	cfg := &config.ServerConfig{
		Firewall: &config.FirewallConfig{
			DefaultPolicy: "allow",
			AllowlistIps:  []string{"127.0.0.1"},
		},
		Hosts: map[string]config.HostConfig{
			"routed-api.loop": {
				Records: []config.DnsRecord{
					{Type: "A", Address: "127.0.0.1"},
				},
				HttpProxy: &config.HttpProxyConfig{
					Enabled:  true,
					Upstream: ts.URL,
					Headers: map[string]string{
						"X-Custom-Env": "production",
					},
					UrlRules: []config.UrlRule{
						{
							Path: "/v1/chat",
							Headers: map[string]string{
								"Authorization": "Bearer injected-secret-key",
							},
						},
					},
				},
			},
		},
	}
	handler := NewHttpHandler(cfg)

	req, _ := http.NewRequest("GET", "http://routed-api.loop/v1/chat/completions", nil)
	req.RequestURI = "/v1/chat/completions"
	req.Host = "routed-api.loop"
	req.RemoteAddr = "172.20.0.15:12345"

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from upstream, got %d", rec.Result().StatusCode)
	}
	if receivedCustomHeader != "production" {
		t.Errorf("expected host header X-Custom-Env=production, got '%s'", receivedCustomHeader)
	}
	if receivedAuthHeader != "Bearer injected-secret-key" {
		t.Errorf("expected URL injected header Authorization='Bearer injected-secret-key', got '%s'", receivedAuthHeader)
	}
}

func TestProxyCommonHelpers(t *testing.T) {
	cfg := &config.ServerConfig{
		Hosts: map[string]config.HostConfig{
			"exact.domain": {
				Records: []config.DnsRecord{
					{Type: "A", Address: "93.184.216.34"},
				},
			},
			"*.wildcard.org": {
				Records: []config.DnsRecord{
					{Type: "A", Address: "93.184.216.35"},
				},
			},
		},
		Firewall: &config.FirewallConfig{
			AllowlistIps: []string{"192.168.1.100"},
		},
	}

	// 1. findHostConfig exact match
	hExact, ok := findHostConfig(cfg, "exact.domain")
	if !ok || len(hExact.Records) == 0 || hExact.Records[0].Address != "93.184.216.34" {
		t.Errorf("expected exact match for exact.domain, got ok=%v, records=%v", ok, hExact.Records)
	}

	// 2. findHostConfig wildcard match
	hWild, ok := findHostConfig(cfg, "sub.wildcard.org")
	if !ok || len(hWild.Records) == 0 || hWild.Records[0].Address != "93.184.216.35" {
		t.Errorf("expected wildcard match for sub.wildcard.org, got ok=%v", ok)
	}

	// 3. resolveHost
	ips, err := resolveHost("exact.domain", cfg)
	if err != nil || len(ips) == 0 || ips[0] != "93.184.216.34" {
		t.Errorf("expected resolveHost to return 93.184.216.34, got ips=%v, err=%v", ips, err)
	}

	// 4. isCrossClientBlocked
	audit.GlobalClientRegistry.RecordClientActivity("172.20.0.99", false, time.Now())
	audit.GlobalClientRegistry.RecordClientActivity("172.20.0.100", false, time.Now())

	// Same IP: allowed
	if isCrossClientBlocked("172.20.0.99", "172.20.0.99", cfg) {
		t.Error("expected same-client communication not to be blocked")
	}

	// Allowed IP in firewall: allowed
	if isCrossClientBlocked("172.20.0.99", "192.168.1.100", cfg) {
		t.Error("expected allowlisted target not to be blocked")
	}

	// Cross-client lateral: blocked
	if !isCrossClientBlocked("172.20.0.99", "172.20.0.100", cfg) {
		t.Error("expected lateral client access to be blocked")
	}
}

func TestHopByHopHeaderFiltering(t *testing.T) {
	if !isHopByHop("connection") || !isHopByHop("keep-alive") || !isHopByHop("transfer-encoding") {
		t.Error("expected standard hop-by-hop headers to be recognized")
	}
	if isHopByHop("authorization") || isHopByHop("x-custom-header") {
		t.Error("expected standard end-to-end headers NOT to be hop-by-hop")
	}
}

func TestUrlRuleUpstreamRouting(t *testing.T) {
	var routedTo string
	srvDefault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		routedTo = "default"
		w.WriteHeader(http.StatusOK)
	}))
	defer srvDefault.Close()

	srvSpecial := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		routedTo = "special"
		w.WriteHeader(http.StatusOK)
	}))
	defer srvSpecial.Close()

	cfg := &config.ServerConfig{
		Firewall: &config.FirewallConfig{
			DefaultPolicy: "allow",
			AllowlistIps:  []string{"127.0.0.1"},
		},
		Hosts: map[string]config.HostConfig{
			"routed-service.local": {
				HttpProxy: &config.HttpProxyConfig{
					Enabled:  true,
					Upstream: srvDefault.URL,
					UrlRules: []config.UrlRule{
						{
							Path:     "/api/special",
							Upstream: srvSpecial.URL,
						},
					},
				},
			},
		},
	}
	handler := NewHttpHandler(cfg)

	// 1. Request to default path
	req1, _ := http.NewRequest("GET", "http://routed-service.local/api/general", nil)
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if routedTo != "default" {
		t.Errorf("expected routedTo='default', got %q", routedTo)
	}

	// 2. Request to special path overridden by UrlRule.Upstream
	req2, _ := http.NewRequest("GET", "http://routed-service.local/api/special/test", nil)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if routedTo != "special" {
		t.Errorf("expected routedTo='special', got %q", routedTo)
	}
}

func TestControlPlanePortBlockingWithLeadingZeros(t *testing.T) {
	cfg := &config.ServerConfig{
		ControlPlane: &config.ControlPlaneConfig{
			Port: 8080,
		},
		Firewall: &config.FirewallConfig{
			DefaultPolicy: "allow",
			AllowlistIps:  []string{"127.0.0.1"},
		},
	}
	handler := NewHttpHandler(cfg)

	// Attempt CONNECT with leading zero: 08080
	reqConnect := httptest.NewRequest("CONNECT", "http://127.0.0.1:08080", nil)
	reqConnect.RequestURI = "127.0.0.1:08080"
	reqConnect.RemoteAddr = "10.0.0.5:12345"
	recConnect := httptest.NewRecorder()
	handler.ServeHTTP(recConnect, reqConnect)

	if recConnect.Code != http.StatusForbidden {
		t.Errorf("expected CONNECT to 08080 to be 403 Forbidden, got %d", recConnect.Code)
	}

	// Attempt GET with leading zero: 08080
	reqGet := httptest.NewRequest("GET", "http://127.0.0.1:08080/api/v1/config", nil)
	reqGet.RemoteAddr = "10.0.0.5:12345"
	recGet := httptest.NewRecorder()
	handler.ServeHTTP(recGet, reqGet)

	if recGet.Code != http.StatusForbidden {
		t.Errorf("expected GET to 08080 to be 403 Forbidden, got %d", recGet.Code)
	}
}

func TestWebSocketHeadersForwarded(t *testing.T) {
	var receivedUpgrade string
	var receivedConnection string

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedUpgrade = r.Header.Get("Upgrade")
		receivedConnection = r.Header.Get("Connection")
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	cfg := &config.ServerConfig{
		Firewall: &config.FirewallConfig{
			DefaultPolicy: "allow",
			AllowlistIps:  []string{"127.0.0.1"},
		},
		Hosts: map[string]config.HostConfig{
			"ws.local": {
				HttpProxy: &config.HttpProxyConfig{
					Enabled:  true,
					Upstream: backend.URL,
				},
			},
		},
	}
	handler := NewHttpHandler(cfg)

	req := httptest.NewRequest("GET", "http://ws.local/socket", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if !strings.EqualFold(receivedUpgrade, "websocket") {
		t.Errorf("expected upstream Upgrade=websocket, got %q", receivedUpgrade)
	}
	if !strings.Contains(strings.ToLower(receivedConnection), "upgrade") {
		t.Errorf("expected upstream Connection containing upgrade, got %q", receivedConnection)
	}
}

