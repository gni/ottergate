package controlplane

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"ottergate/pkg/audit"
	"ottergate/pkg/config"
	"ottergate/pkg/crypto"
	"ottergate/pkg/firewall"
)

type ControlPlane struct {
	mu                 sync.RWMutex
	cfg                *config.ServerConfig
	port               int
	socketPath         string
	apiKey             string
	blindIndexSalt     string
	configFilePath     string
	tlsCfg             *config.TlsConfig
	listener           net.Listener
	subscribers        []func(*config.ServerConfig)
	seenNonces         map[string]bool
	currentPoWWindow   int64
	expectedApiKeyHash string
	apiKeySecret       []byte
	deviceSecret       []byte
	tlsActive          bool
	stopChan           chan struct{}
	stopOnce           sync.Once
	server             *http.Server
}

func NewControlPlane(
	port int,
	socketPath string,
	apiKey string,
	blindIndexSalt string,
	initialConfig *config.ServerConfig,
	configFilePath string,
	tlsCfg *config.TlsConfig,
) *ControlPlane {
	apiKeySecret := crypto.HKDF([]byte(blindIndexSalt), nil, []byte("api_key_derivation"), 32)
	deviceSecret := crypto.HKDF([]byte(blindIndexSalt), nil, []byte("device_id_derivation"), 32)

	mac := hmac.New(sha256.New, apiKeySecret)
	mac.Write([]byte(apiKey))
	expectedHash := hex.EncodeToString(mac.Sum(nil))

	return &ControlPlane{
		cfg:                initialConfig,
		port:               port,
		socketPath:         socketPath,
		apiKey:             apiKey,
		blindIndexSalt:     blindIndexSalt,
		configFilePath:     filepath.Clean(configFilePath),
		tlsCfg:             tlsCfg,
		seenNonces:         make(map[string]bool),
		expectedApiKeyHash: expectedHash,
		apiKeySecret:       apiKeySecret,
		deviceSecret:       deviceSecret,
		stopChan:           make(chan struct{}),
	}
}

func (cp *ControlPlane) Subscribe(callback func(*config.ServerConfig)) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.subscribers = append(cp.subscribers, callback)
}

func (cp *ControlPlane) UpdateConfig(newCfg *config.ServerConfig) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.cfg = newCfg
}

func encryptHeaderMap(headers map[string]string) {
	for k, v := range headers {
		if !crypto.IsEncrypted(v) {
			if enc, err := crypto.EncryptSecret(v); err == nil {
				headers[k] = enc
			}
		}
	}
}

func encryptHostProxyHeaders(host *config.HostConfig) {
	if host != nil && host.HttpProxy != nil {
		encryptHeaderMap(host.HttpProxy.Headers)
		for _, rule := range host.HttpProxy.UrlRules {
			encryptHeaderMap(rule.Headers)
		}
	}
}

func (cp *ControlPlane) Start() error {
	var l net.Listener
	var err error

	cp.mu.Lock()
	tc := cp.tlsCfg
	socketPath := cp.socketPath
	port := cp.port
	cp.mu.Unlock()

	var tlsConfig *tls.Config
	var active bool
	if tc != nil {
		tlsCfg, tlsErr := crypto.LoadServerTlsConfig(tc)
		if tlsErr != nil {
			audit.Logger.Error(fmt.Sprintf("Control Plane TLS initialization bypassed: %s. Control Plane will fallback to plaintext/HTTP.", tlsErr.Error()))
		} else {
			tlsConfig = tlsCfg
			active = true
		}
	}

	cp.mu.Lock()
	cp.tlsActive = active
	cp.mu.Unlock()

	if socketPath != "" {
		_ = os.MkdirAll(filepath.Dir(socketPath), 0700)
		if _, err := os.Stat(socketPath); err == nil {
			_ = os.Remove(socketPath)
		}
		l, err = net.Listen("unix", socketPath)
		if err != nil {
			return err
		}
		_ = os.Chmod(socketPath, 0600)
		audit.Logger.System(fmt.Sprintf("Control Plane locked strictly to Unix Domain Socket at %s", socketPath))
	} else {
		addr := fmt.Sprintf(":%d", port)
		l, err = net.Listen("tcp", addr)
		if err != nil {
			addr = fmt.Sprintf("0.0.0.0:%d", port)
			l, err = net.Listen("tcp", addr)
			if err != nil {
				return err
			}
		}
		if tcpAddr, ok := l.Addr().(*net.TCPAddr); ok {
			cp.port = tcpAddr.Port
		}
		protocol := "HTTP"
		if tlsConfig != nil {
			protocol = "HTTPS/mTLS"
		}
		audit.Logger.System(fmt.Sprintf("Control Plane active using %s on port %d", protocol, cp.port))
	}

	if tlsConfig != nil {
		l = tls.NewListener(l, tlsConfig)
	}

	cp.listener = l

	server := &http.Server{
		Handler:           cp,
		ReadHeaderTimeout: 5 * time.Second,
	}
	cp.server = server

	go func() {
		if err := server.Serve(l); err != nil && err != http.ErrServerClosed {
			audit.Logger.Error(fmt.Sprintf("Control Plane server execution fault: %s", err.Error()))
		}
	}()

	go func() {
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			<-cp.stopChan
			cancel()
		}()
		Streamer.Start(ctx)
	}()

	return nil
}

func (cp *ControlPlane) Stop() error {
	cp.stopOnce.Do(func() {
		close(cp.stopChan)
	})
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if cp.server != nil {
		_ = cp.server.Close()
	}
	if cp.listener != nil {
		_ = cp.listener.Close()
		if cp.socketPath != "" {
			_ = os.Remove(cp.socketPath)
		}
	}
	return nil
}

func (cp *ControlPlane) verifyProofOfWork(nonce string, deviceHash string, payloadHash string) error {
	timeWindow := time.Now().Unix() / 300

	checkWindow := func(w int64) bool {
		challenge := fmt.Sprintf("%s:%d:%s:%s", cp.blindIndexSalt, w, deviceHash, payloadHash)
		h := sha256.New()
		h.Write([]byte(challenge + nonce))
		hashStr := hex.EncodeToString(h.Sum(nil))
		return strings.HasPrefix(hashStr, "0000")
	}

	validWindow := int64(0)
	if checkWindow(timeWindow) {
		validWindow = timeWindow
	} else if checkWindow(timeWindow - 1) {
		validWindow = timeWindow - 1
	}

	if validWindow == 0 {
		return errors.New("Invalid Proof of Work Challenge")
	}

	cp.mu.Lock()
	defer cp.mu.Unlock()
	if cp.currentPoWWindow != timeWindow {
		cp.currentPoWWindow = timeWindow
		for k := range cp.seenNonces {
			var w int64
			if _, err := fmt.Sscanf(k, "%d:", &w); err == nil && w < timeWindow-1 {
				delete(cp.seenNonces, k)
			}
		}
	}

	windowNonceKey := fmt.Sprintf("%d:%s:%s:%s", validWindow, deviceHash, payloadHash, nonce)
	if cp.seenNonces[windowNonceKey] {
		return errors.New("Proof of Work challenge nonce already used")
	}

	cp.seenNonces[windowNonceKey] = true
	return nil
}

func (cp *ControlPlane) authenticate(r *http.Request, isMutation bool, bodyBytes []byte) (string, error) {
	apiKey := strings.TrimSpace(r.Header.Get("X-Api-Key"))
	deviceId := strings.TrimSpace(r.Header.Get("X-Device-Id"))
	nonce := strings.TrimSpace(r.Header.Get("X-Pow-Nonce"))

	if apiKey == "" {
		return "", errors.New("Missing API Key")
	}

	mac := hmac.New(sha256.New, cp.apiKeySecret)
	mac.Write([]byte(apiKey))
	providedHash := hex.EncodeToString(mac.Sum(nil))

	expectedBuf := []byte(cp.expectedApiKeyHash)
	providedBuf := []byte(providedHash)

	if subtle.ConstantTimeCompare(expectedBuf, providedBuf) != 1 {
		return "", errors.New("Unauthorized Access")
	}

	if deviceId == "" {
		return "", errors.New("Authentication Validation Failed (Missing device id)")
	}

	macD := hmac.New(sha256.New, cp.deviceSecret)
	macD.Write([]byte(deviceId))
	deviceHash := hex.EncodeToString(macD.Sum(nil))

	if isMutation {
		if nonce == "" {
			return "", errors.New("Mutation endpoint requires x-pow-nonce header")
		}
		h := sha256.New()
		h.Write(bodyBytes)
		payloadHash := hex.EncodeToString(h.Sum(nil))

		if err := cp.verifyProofOfWork(nonce, deviceHash, payloadHash); err != nil {
			return "", err
		}
	}

	return deviceHash, nil
}

func (cp *ControlPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			audit.Logger.Error(fmt.Sprintf("Control Plane ServeHTTP panic recovered: %v", rec))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"Internal Server Error"}`))
		}
	}()
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Permissions-Policy", "interest-cohort=()")

	clientIp, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		clientIp = r.RemoteAddr
		if clientIp == "" || clientIp == "@" {
			clientIp = "local"
		}
	}

	sandboxSubnetsEnv := os.Getenv("OTTERGATE_SANDBOX_SUBNETS")
	isBlockedSandbox := false
	if sandboxSubnetsEnv != "" {
		ip := net.ParseIP(clientIp)
		if ip != nil {
			for _, subnetStr := range strings.Split(sandboxSubnetsEnv, ",") {
				_, subnetNet, err := net.ParseCIDR(strings.TrimSpace(subnetStr))
				if err == nil && subnetNet.Contains(ip) {
					isBlockedSandbox = true
					break
				}
			}
		}
	}
	if !isBlockedSandbox && clientIp != "127.0.0.1" && clientIp != "::1" && clientIp != "local" && clientIp != "" {
		isAllowlisted := false
		if cp.cfg != nil && cp.cfg.Firewall != nil {
			for _, allowed := range cp.cfg.Firewall.AllowlistIps {
				if firewall.Engine.NormalizeIp(allowed) == firewall.Engine.NormalizeIp(clientIp) {
					isAllowlisted = true
					break
				}
			}
		}
		if !isAllowlisted && audit.GlobalClientRegistry.IsKnownClient(clientIp) {
			isBlockedSandbox = true
		}
	}

	if isBlockedSandbox {
		audit.Logger.Error(fmt.Sprintf("[SECURITY] Blocked Control Plane access attempt from sandboxed client IP: %s", clientIp))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"Security Violation: Sandboxed containers are strictly forbidden from accessing the Control Plane."}`))
		return
	}

	method := r.Method

	if r.URL.Path == "/metrics" {
		if method != "GET" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write([]byte(audit.Logger.GetMetricsPrometheus()))
		return
	}

	if r.URL.Path == "/healthz" {
		if method != "GET" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(fmt.Sprintf(`{"status":"healthy","timestamp":%d}`, time.Now().Unix())))
		return
	}

	if r.URL.Path == "/" || r.URL.Path == "/dashboard" {
		if method != "GET" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(DashboardHTML))
		return
	}

	if strings.HasPrefix(r.URL.Path, "/api/v1/") {
		w.Header().Set("Content-Type", "application/json")
		isMutation := method == "PUT" || method == "POST"
		var bodyBytes []byte

		if isMutation {
			limitReader := io.LimitReader(r.Body, 1048576+1)
			var err error
			bodyBytes, err = io.ReadAll(limitReader)
			if err != nil || len(bodyBytes) > 1048576 {
				audit.Logger.Error(fmt.Sprintf("Control Plane API Fault: HTTP 413 | Payload size limit exceeded | Client: %s", clientIp))
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				_, _ = w.Write([]byte(`{"error":"Payload size limit exceeded"}`))
				return
			}
		}

		deviceHash, err := cp.authenticate(r, isMutation, bodyBytes)
		if err != nil {
			statusCode := http.StatusUnauthorized
			if strings.Contains(err.Error(), "Proof of Work") {
				statusCode = http.StatusForbidden
			}
			audit.Logger.Error(fmt.Sprintf("Control Plane API Fault: HTTP %d | %s | Client: %s", statusCode, err.Error(), clientIp))
			w.WriteHeader(statusCode)
			_, _ = w.Write([]byte(fmt.Sprintf(`{"error":%q}`, err.Error())))
			return
		}

		if r.URL.Path == "/api/v1/logs" {
			if method != "GET" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusOK)
			events := audit.GlobalBuffer.GetEvents()
			data, err := json.Marshal(events)
			if err != nil {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			_, _ = w.Write(data)
			return
		}

		if r.URL.Path == "/api/v1/containers" {
			if method != "GET" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusOK)
			IPToName.RLock()
			data, _ := json.Marshal(IPToName.Map)
			IPToName.RUnlock()
			_, _ = w.Write(data)
			return
		}

		if r.URL.Path == "/api/v1/clients" {
			if method != "GET" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusOK)
			clients := audit.GlobalClientRegistry.GetClients()

			IPToName.RLock()
			for i := range clients {
				if cName, exists := IPToName.Map[clients[i].IP]; exists && cName != "" {
					clients[i].Name = cName
				}
			}
			knownIps := make(map[string]bool)
			for _, c := range clients {
				knownIps[c.IP] = true
			}
			for ip, name := range IPToName.Map {
				if net.ParseIP(ip) != nil && !knownIps[ip] && ip != "127.0.0.1" && ip != "::1" && ip != "" {
					clients = append(clients, audit.ClientInfo{
						IP:        ip,
						Name:      name,
						FirstSeen: time.Now(),
						LastSeen:  time.Now(),
						Isolated:  true,
						Status:    "active",
					})
				}
			}
			IPToName.RUnlock()

			sort.Slice(clients, func(i, j int) bool {
				if clients[i].LastSeen.Equal(clients[j].LastSeen) {
					return clients[i].IP < clients[j].IP
				}
				return clients[i].LastSeen.After(clients[j].LastSeen)
			})

			data, _ := json.Marshal(clients)
			_, _ = w.Write(data)
			return
		}

		if r.URL.Path == "/api/v1/controlplane-status" {
			if method != "GET" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusOK)
			cp.mu.RLock()
			maskedHash := ""
			if len(cp.expectedApiKeyHash) >= 8 {
				maskedHash = cp.expectedApiKeyHash[:8] + "..."
			}
			status := map[string]interface{}{
				"port":               cp.port,
				"socketPath":         cp.socketPath,
				"configFilePath":     cp.configFilePath,
				"blindIndexSalt":     cp.blindIndexSalt,
				"expectedApiKeyHash": maskedHash,
				"currentPoWWindow":   cp.currentPoWWindow,
				"seenNoncesCount":    len(cp.seenNonces),
				"subscribersCount":   len(cp.subscribers),
				"tlsEnabled":         cp.tlsActive,
			}
			cp.mu.RUnlock()
			data, _ := json.Marshal(status)
			_, _ = w.Write(data)
			return
		}

		if r.URL.Path == "/api/v1/pow-challenge" {
			if method != "GET" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			payloadHash := r.URL.Query().Get("payload_hash")
			if payloadHash == "" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"Missing payload_hash query parameter"}`))
				return
			}
			timeWindow := time.Now().Unix() / 300
			challenge := fmt.Sprintf("%s:%d:%s:%s", cp.blindIndexSalt, timeWindow, deviceHash, payloadHash)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(fmt.Sprintf(`{"challenge":%q}`, challenge)))
			return
		}

		if r.URL.Path == "/api/v1/config" {
			if method == "GET" {
				cp.mu.RLock()
				data, _ := json.Marshal(cp.cfg)
				cp.mu.RUnlock()

				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(data)
				audit.Logger.HTTP(clientIp, "GET", "control-plane", r.URL.Path, 200, "Config retrieved")
				return
			}

			if method == "PUT" {
				newCfg, err := config.ParseServerConfig(bodyBytes)
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(fmt.Sprintf(`{"error":%q}`, err.Error())))
					return
				}

				cp.mu.Lock()
				defer cp.mu.Unlock()

				for _, host := range newCfg.Hosts {
					encryptHostProxyHeaders(&host)
				}
				for _, client := range newCfg.Clients {
					encryptHeaderMap(client.Headers)
					for _, host := range client.Hosts {
						encryptHostProxyHeaders(&host)
					}
				}

				_ = os.MkdirAll(filepath.Dir(cp.configFilePath), 0755)
				tempPath := fmt.Sprintf("%s.tmp.%d", cp.configFilePath, time.Now().UnixNano())
				tempFile, err := os.OpenFile(tempPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
				if err != nil {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"error":"failed to create persistent temp file"}`))
					return
				}

				// Persist base server configuration to config.json without embedding client overrides,
				// as per-client profiles are cleanly separated into individual files in clients/
				cfgToSave := *newCfg
				cfgToSave.Clients = nil

				enc := json.NewEncoder(tempFile)
				enc.SetIndent("", "  ")
				if err := enc.Encode(&cfgToSave); err != nil {
					tempFile.Close()
					_ = os.Remove(tempPath)
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"error":"failed to serialize configuration"}`))
					return
				}
				_ = tempFile.Sync()
				tempFile.Close()

				if err := os.Rename(tempPath, cp.configFilePath); err != nil {
					_ = os.Remove(tempPath)
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"error":"failed to atomically replace configuration file"}`))
					return
				}

				cp.cfg = newCfg

				// Automatically generate and synchronize client configuration files in clients/
				clientsDir := filepath.Join(filepath.Dir(cp.configFilePath), "clients")
				if syncErr := config.SyncAllClientConfigFiles(clientsDir, newCfg); syncErr != nil {
					audit.Logger.Error(fmt.Sprintf("Failed to synchronize client config files: %s", syncErr.Error()))
				}

				for _, callback := range cp.subscribers {
					go func(cb func(*config.ServerConfig)) {
						defer func() { _ = recover() }()
						cb(newCfg)
					}(callback)
				}

				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(fmt.Sprintf(`{"success":true,"timestamp":%d,"device":%q}`, time.Now().UnixMilli(), deviceHash)))
				audit.Logger.HTTP(clientIp, "PUT", "control-plane", r.URL.Path, 200, "Config updated")
				return
			}
		}

		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"Endpoint Not Found"}`))
		return
	}

	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`{"error":"Endpoint Not Found"}`))
}
