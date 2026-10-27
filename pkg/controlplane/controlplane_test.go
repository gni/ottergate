package controlplane

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"ottergate/pkg/audit"
	"ottergate/pkg/config"
	"ottergate/pkg/crypto"
)

func solvePoW(challenge string) string {
	var nonce int
	for {
		nonceStr := fmt.Sprintf("%d", nonce)
		h := sha256.New()
		h.Write([]byte(challenge + nonceStr))
		if strings.HasPrefix(hex.EncodeToString(h.Sum(nil)), "0000") {
			return nonceStr
		}
		nonce++
	}
}

func setupTestControlPlane(t *testing.T) (*ControlPlane, string) {
	tmpDir, err := os.MkdirTemp("", "ottergate-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %s", err)
	}

	configFilePath := filepath.Join(tmpDir, "config.json")
	initialCfg := &config.ServerConfig{
		Port:            53,
		FallbackDns:     "1.1.1.1",
		DnsCacheMaxSize: 1024,
		DnsCacheTtlMs:   60000,
		Hosts:           map[string]config.HostConfig{},
	}

	data, err := json.Marshal(initialCfg)
	if err != nil {
		t.Fatalf("failed to marshal config: %s", err)
	}

	if err := os.WriteFile(configFilePath, data, 0644); err != nil {
		t.Fatalf("failed to write config file: %s", err)
	}

	cp := NewControlPlane(
		8080,
		"",
		"test-api-key-secret-123",
		"test-blind-index-salt-456",
		initialCfg,
		configFilePath,
		nil,
	)

	return cp, tmpDir
}

func TestGetControlPlaneStatusUnauthenticated(t *testing.T) {
	cp, tmpDir := setupTestControlPlane(t)
	defer os.RemoveAll(tmpDir)

	req := httptest.NewRequest("GET", "/api/v1/controlplane-status", nil)
	w := httptest.NewRecorder()

	cp.ServeHTTP(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected status %d, got %d", http.StatusUnauthorized, resp.StatusCode)
	}

	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "Missing API Key") {
		t.Errorf("expected error 'Missing API Key', got '%s'", string(body))
	}
}

func TestGetControlPlaneStatusAuthenticated(t *testing.T) {
	cp, tmpDir := setupTestControlPlane(t)
	defer os.RemoveAll(tmpDir)

	req := httptest.NewRequest("GET", "/api/v1/controlplane-status", nil)
	req.Header.Set("X-Api-Key", "test-api-key-secret-123")
	req.Header.Set("X-Device-Id", "workstation-100")
	w := httptest.NewRecorder()

	cp.ServeHTTP(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}

	var status map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		t.Fatalf("failed to decode response: %s", err)
	}

	if status["port"].(float64) != 8080 {
		t.Errorf("expected port 8080, got %v", status["port"])
	}

	if status["blindIndexSalt"].(string) != "test-blind-index-salt-456" {
		t.Errorf("expected salt, got %v", status["blindIndexSalt"])
	}

	if status["subscribersCount"].(float64) != 0 {
		t.Errorf("expected 0 subscribers, got %v", status["subscribersCount"])
	}
}

func TestGetPowChallengeAndAtomicMutation(t *testing.T) {
	cp, tmpDir := setupTestControlPlane(t)
	defer os.RemoveAll(tmpDir)

	// 1. Construct modified configuration payload using exact HostConfig schema
	newCfg := &config.ServerConfig{
		Port:            53,
		FallbackDns:     "8.8.8.8",
		DnsCacheMaxSize: 2048,
		DnsCacheTtlMs:   120000,
		Hosts: map[string]config.HostConfig{
			"custom.domain": {
				Records: []config.DnsRecord{
					{Type: "A", Address: "10.0.0.1"},
				},
			},
		},
	}
	payloadBytes, err := json.Marshal(newCfg)
	if err != nil {
		t.Fatalf("failed to marshal config: %s", err)
	}

	// 2. Compute Payload Hash
	hPay := sha256.New()
	hPay.Write(payloadBytes)
	payloadHash := hex.EncodeToString(hPay.Sum(nil))

	// 3. Get PoW Challenge
	challengeReq := httptest.NewRequest("GET", fmt.Sprintf("/api/v1/pow-challenge?payload_hash=%s", payloadHash), nil)
	challengeReq.Header.Set("X-Api-Key", "test-api-key-secret-123")
	challengeReq.Header.Set("X-Device-Id", "workstation-100")
	wChallenge := httptest.NewRecorder()

	cp.ServeHTTP(wChallenge, challengeReq)

	if wChallenge.Result().StatusCode != http.StatusOK {
		t.Fatalf("failed to get challenge: status %d", wChallenge.Result().StatusCode)
	}

	var challengeData map[string]string
	if err := json.NewDecoder(wChallenge.Result().Body).Decode(&challengeData); err != nil {
		t.Fatalf("failed to decode challenge: %s", err)
	}
	challenge := challengeData["challenge"]

	// 4. Solve Proof of Work constraint (Starts with "0000")
	nonceStr := solvePoW(challenge)

	// 5. Submit config PUT mutation with solved nonce
	mutationReq := httptest.NewRequest("PUT", "/api/v1/config", bytes.NewReader(payloadBytes))
	mutationReq.Header.Set("X-Api-Key", "test-api-key-secret-123")
	mutationReq.Header.Set("X-Device-Id", "workstation-100")
	mutationReq.Header.Set("X-Pow-Nonce", nonceStr)
	wMutation := httptest.NewRecorder()

	cp.ServeHTTP(wMutation, mutationReq)

	resp := wMutation.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("mutation failed: status %d", resp.StatusCode)
	}

	var mutationResult map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&mutationResult); err != nil {
		t.Fatalf("failed to decode mutation result: %s", err)
	}

	if mutationResult["success"].(bool) != true {
		t.Errorf("expected success true, got %v", mutationResult["success"])
	}

	// 6. Verify configuration file was atomically updated
	cp.mu.RLock()
	currentFallback := cp.cfg.FallbackDns
	currentCacheSize := cp.cfg.DnsCacheMaxSize
	cp.mu.RUnlock()

	if currentFallback != "8.8.8.8" {
		t.Errorf("expected FallbackDNS '8.8.8.8', got '%s'", currentFallback)
	}
	if currentCacheSize != 2048 {
		t.Errorf("expected cache size 2048, got %d", currentCacheSize)
	}

	// Verify config.json does not contain clients when none provided
	fileBytes, _ := os.ReadFile(cp.configFilePath)
	if strings.Contains(string(fileBytes), `"clients"`) {
		t.Errorf("expected config.json to not contain clients, got %s", string(fileBytes))
	}
}

func TestPutConfigClientsSeparation(t *testing.T) {
	cp, tmpDir := setupTestControlPlane(t)
	defer os.RemoveAll(tmpDir)

	newCfg := &config.ServerConfig{
		Port:        53,
		FallbackDns: "1.1.1.1",
		Hosts: map[string]config.HostConfig{
			"global.loop": {
				Records: []config.DnsRecord{
					{Type: "A", Address: "10.0.0.1"},
				},
			},
		},
		Clients: map[string]config.ClientConfig{
			"172.20.0.100": {
				Name: "alpha-client",
				IP:   "172.20.0.100",
				Hosts: map[string]config.HostConfig{
					"alpha-private.loop": {
						Records: []config.DnsRecord{
							{Type: "A", Address: "172.20.0.53"},
						},
					},
				},
			},
		},
	}
	payloadBytes, err := json.Marshal(newCfg)
	if err != nil {
		t.Fatalf("failed to marshal config: %s", err)
	}

	hPay := sha256.New()
	hPay.Write(payloadBytes)
	payloadHash := hex.EncodeToString(hPay.Sum(nil))

	challengeReq := httptest.NewRequest("GET", fmt.Sprintf("/api/v1/pow-challenge?payload_hash=%s", payloadHash), nil)
	challengeReq.Header.Set("X-Api-Key", "test-api-key-secret-123")
	challengeReq.Header.Set("X-Device-Id", "workstation-100")
	wChallenge := httptest.NewRecorder()

	cp.ServeHTTP(wChallenge, challengeReq)

	var challengeData map[string]string
	_ = json.NewDecoder(wChallenge.Result().Body).Decode(&challengeData)
	challenge := challengeData["challenge"]
	nonceStr := solvePoW(challenge)

	mutationReq := httptest.NewRequest("PUT", "/api/v1/config", bytes.NewReader(payloadBytes))
	mutationReq.Header.Set("X-Api-Key", "test-api-key-secret-123")
	mutationReq.Header.Set("X-Device-Id", "workstation-100")
	mutationReq.Header.Set("X-Pow-Nonce", nonceStr)
	wMutation := httptest.NewRecorder()

	cp.ServeHTTP(wMutation, mutationReq)

	if wMutation.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", wMutation.Result().StatusCode)
	}

	// 1. Verify config.json does NOT contain the "clients" block (preventing dual host configs)
	fileBytes, err := os.ReadFile(cp.configFilePath)
	if err != nil {
		t.Fatalf("failed to read config file: %v", err)
	}
	if strings.Contains(string(fileBytes), `"clients"`) {
		t.Errorf("expected config.json to not contain clients block, got %s", string(fileBytes))
	}
	if !strings.Contains(string(fileBytes), `"global.loop"`) {
		t.Errorf("expected config.json to contain global.loop host, got %s", string(fileBytes))
	}

	// 2. Verify separated client file exists in clients/ directory
	clientFile := filepath.Join(tmpDir, "clients", "alpha-client-172200100.json")
	clientBytes, err := os.ReadFile(clientFile)
	if err != nil {
		t.Fatalf("expected client file %s to exist, err: %v", clientFile, err)
	}
	if !strings.Contains(string(clientBytes), `"alpha-private.loop"`) {
		t.Errorf("expected client file to contain alpha-private.loop, got %s", string(clientBytes))
	}

	// 3. Verify in-memory config retains clients
	cp.mu.RLock()
	defer cp.mu.RUnlock()
	if _, ok := cp.cfg.Clients["172.20.0.100"]; !ok {
		t.Errorf("expected in-memory config to retain client profile")
	}
}

func TestPutConfigWithInvalidProofOfWork(t *testing.T) {
	cp, tmpDir := setupTestControlPlane(t)
	defer os.RemoveAll(tmpDir)

	newCfg := &config.ServerConfig{
		Port:            53,
		FallbackDns:     "8.8.8.8",
		DnsCacheMaxSize: 2048,
		Hosts:           map[string]config.HostConfig{},
	}
	payloadBytes, _ := json.Marshal(newCfg)

	mutationReq := httptest.NewRequest("PUT", "/api/v1/config", bytes.NewReader(payloadBytes))
	mutationReq.Header.Set("X-Api-Key", "test-api-key-secret-123")
	mutationReq.Header.Set("X-Device-Id", "workstation-100")
	mutationReq.Header.Set("X-Pow-Nonce", "invalid-nonce-9999")
	wMutation := httptest.NewRecorder()

	cp.ServeHTTP(wMutation, mutationReq)

	resp := wMutation.Result()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("expected status %d (Forbidden), got %d", http.StatusForbidden, resp.StatusCode)
	}

	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "Invalid Proof of Work Challenge") {
		t.Errorf("expected error 'Invalid Proof of Work Challenge', got '%s'", string(body))
	}
}

func TestGracefulTlsConfigFailure(t *testing.T) {
	tc := &config.TlsConfig{
		Cert: "/nonexistent/path/server.crt",
		Key:  "/nonexistent/path/server.key",
	}

	// 1. Verify LoadServerTlsConfig succeeds on startup but the GetCertificate callback fails gracefully for missing files
	tlsCfg, err := crypto.LoadServerTlsConfig(tc)
	if err != nil {
		t.Fatalf("expected LoadServerTlsConfig to succeed on startup, got error: %v", err)
	}
	_, cbErr := tlsCfg.GetCertificate(&tls.ClientHelloInfo{})
	if cbErr == nil {
		t.Fatal("expected GetCertificate callback to fail when files are missing, got nil")
	}
	if !strings.Contains(cbErr.Error(), "failed to read cert") {
		t.Errorf("expected cert read error from callback, got: %v", cbErr)
	}

	// 2. Verify ControlPlane starts up successfully and binds a TLS listener
	tmpDir, err := os.MkdirTemp("", "ottergate-test-tls-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %s", err)
	}
	defer os.RemoveAll(tmpDir)

	configFilePath := filepath.Join(tmpDir, "config.json")
	initialCfg := &config.ServerConfig{
		Port:            53,
		FallbackDns:     "1.1.1.1",
		Hosts:           map[string]config.HostConfig{},
	}
	data, _ := json.Marshal(initialCfg)
	_ = os.WriteFile(configFilePath, data, 0644)

	// Construct ControlPlane with configured but missing certificates
	cp := NewControlPlane(
		0, // random available port
		"",
		"test-api-key",
		"test-salt",
		initialCfg,
		configFilePath,
		tc,
	)

	// Since port is 0, net.Listen("tcp", "0.0.0.0:0") will bind to a random free port.
	if err := cp.Start(); err != nil {
		t.Fatalf("ControlPlane.Start() returned error: %v (expected it to start successfully and handle handshakes dynamically)", err)
	}
	defer cp.Stop()

	// Verify it reports as TLS enabled
	cp.mu.RLock()
	tlsActive := cp.tlsActive
	cp.mu.RUnlock()

	if !tlsActive {
		t.Error("expected Control Plane to have tlsActive = true since TLS is configured and active")
	}
}

func TestGetClientsEndpoint(t *testing.T) {
	cp, tmpDir := setupTestControlPlane(t)
	defer os.RemoveAll(tmpDir)

	audit.GlobalClientRegistry.RecordClientActivity("172.20.0.88", false, time.Now())

	req := httptest.NewRequest("GET", "/api/v1/clients", nil)
	req.Header.Set("X-Api-Key", "test-api-key-secret-123")
	req.Header.Set("X-Device-Id", "workstation-100")
	rec := httptest.NewRecorder()

	cp.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}

	var clients []audit.ClientInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &clients); err != nil {
		t.Fatalf("failed to unmarshal clients: %v", err)
	}

	found := false
	for _, c := range clients {
		if c.IP == "172.20.0.88" {
			found = true
			if !c.Isolated {
				t.Error("expected client to be marked isolated")
			}
		}
	}
	if !found {
		t.Error("expected 172.20.0.88 in clients response")
	}
}

func TestControlPlaneSecurityHeaders(t *testing.T) {
	cp, tmpDir := setupTestControlPlane(t)
	defer os.RemoveAll(tmpDir)

	req := httptest.NewRequest("GET", "/healthz", nil)
	rec := httptest.NewRecorder()
	cp.ServeHTTP(rec, req)

	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("expected X-Content-Type-Options=nosniff, got %q", rec.Header().Get("X-Content-Type-Options"))
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("expected X-Frame-Options=DENY, got %q", rec.Header().Get("X-Frame-Options"))
	}
	if rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("expected Referrer-Policy=no-referrer, got %q", rec.Header().Get("Referrer-Policy"))
	}
}

func TestPayloadLimitExceeded(t *testing.T) {
	cp, tmpDir := setupTestControlPlane(t)
	defer os.RemoveAll(tmpDir)

	// Send an oversized body (> 1MB)
	oversized := make([]byte, 1048576+50)
	req := httptest.NewRequest("PUT", "/api/v1/config", bytes.NewReader(oversized))
	req.Header.Set("X-Api-Key", "test-api-key-secret-123")
	req.Header.Set("X-Device-Id", "test-device")
	req.Header.Set("X-Pow-Nonce", "nonce-1")

	rec := httptest.NewRecorder()
	cp.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("expected HTTP 413 Payload Too Large, got %d", rec.Code)
	}
}

func TestControlPlaneBlocksKnownSandboxClient(t *testing.T) {
	cp, tmpDir := setupTestControlPlane(t)
	defer os.RemoveAll(tmpDir)

	sandboxIP := "172.20.0.99"
	audit.GlobalClientRegistry.RecordClientActivity(sandboxIP, false, time.Now())

	req := httptest.NewRequest("GET", "/healthz", nil)
	req.RemoteAddr = sandboxIP + ":54321"
	rec := httptest.NewRecorder()

	cp.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden for sandboxed client accessing control plane, got %d", rec.Code)
	}
}

