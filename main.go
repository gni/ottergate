package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"ottergate/pkg/audit"
	"ottergate/pkg/config"
	"ottergate/pkg/controlplane"
	"ottergate/pkg/crypto"
	"ottergate/pkg/dns"
	"ottergate/pkg/proxy"
)

const CLI_VERSION = "0.1.15"

type OttergateDaemon struct {
	mu          sync.Mutex
	cfg         *config.ServerConfig
	dnsServer   *dns.DevDnsServer
	dnsHandler  *dns.DnsHandler
	httpHandler *proxy.HttpHandler
	sniProxy    *proxy.SniProxyService
}

func portOrDefault(p *int, def int) int {
	if p != nil {
		return *p
	}
	return def
}

func (zd *OttergateDaemon) startLocked(cfg *config.ServerConfig) error {
	zd.cfg = cfg

	dnsServer := dns.NewDevDnsServer(cfg)
	dnsHandler := dns.NewDnsHandler(dnsServer, cfg)
	if err := dnsHandler.Start(); err != nil {
		return err
	}
	zd.dnsServer = dnsServer
	zd.dnsHandler = dnsHandler
	audit.Logger.System(fmt.Sprintf("DNS Listener actively enforcing Zero-Trust boundaries on port %d", cfg.Port))

	httpPort := portOrDefault(cfg.HttpPort, 80)
	httpHandler := proxy.NewHttpHandler(cfg)
	if err := httpHandler.Start(); err != nil {
		_ = dnsHandler.Stop()
		return err
	}
	zd.httpHandler = httpHandler
	audit.Logger.System(fmt.Sprintf("HTTP L7 Sandbox Router active on port %d", httpPort))

	httpsPort := portOrDefault(cfg.HttpsPort, 443)
	sniProxy := proxy.NewSniProxyService(cfg, httpHandler)
	if err := sniProxy.Start(); err != nil {
		_ = dnsHandler.Stop()
		_ = httpHandler.Stop()
		return err
	}
	zd.sniProxy = sniProxy
	audit.Logger.System(fmt.Sprintf("SNI Proxy active on port %d", httpsPort))

	return nil
}

func (zd *OttergateDaemon) stopLocked() {
	if zd.dnsHandler != nil {
		_ = zd.dnsHandler.Stop()
		zd.dnsHandler = nil
	}
	if zd.httpHandler != nil {
		_ = zd.httpHandler.Stop()
		zd.httpHandler = nil
	}
	if zd.sniProxy != nil {
		_ = zd.sniProxy.Stop()
		zd.sniProxy = nil
	}
	zd.dnsServer = nil

	audit.Logger.System("Subsystems halted. Sockets closed.")
}

func (zd *OttergateDaemon) Start(cfg *config.ServerConfig) error {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	return zd.startLocked(cfg)
}

func (zd *OttergateDaemon) Stop() {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	zd.stopLocked()
}

func (zd *OttergateDaemon) UpdateConfig(newCfg *config.ServerConfig) error {
	zd.mu.Lock()
	defer zd.mu.Unlock()

	oldCfg := zd.cfg
	portsChanged := false
	if oldCfg != nil {
		if oldCfg.Port != newCfg.Port ||
			portOrDefault(oldCfg.HttpPort, 80) != portOrDefault(newCfg.HttpPort, 80) ||
			portOrDefault(oldCfg.HttpsPort, 443) != portOrDefault(newCfg.HttpsPort, 443) ||
			portOrDefault(oldCfg.DotPort, 853) != portOrDefault(newCfg.DotPort, 853) ||
			portOrDefault(oldCfg.DohPort, 8443) != portOrDefault(newCfg.DohPort, 8443) {
			portsChanged = true
		}
	}

	if portsChanged || zd.dnsHandler == nil || zd.httpHandler == nil || zd.sniProxy == nil {
		audit.Logger.System("Port mapping altered. Rebinding daemon listeners...")
		zd.stopLocked()
		return zd.startLocked(newCfg)
	}

	zd.cfg = newCfg
	if zd.dnsServer != nil {
		zd.dnsServer.UpdateConfig(newCfg)
	}
	if zd.dnsHandler != nil {
		zd.dnsHandler.UpdateConfig(newCfg)
	}
	if zd.httpHandler != nil {
		zd.httpHandler.UpdateConfig(newCfg)
	}
	if zd.sniProxy != nil {
		zd.sniProxy.UpdateConfig(newCfg)
	}
	audit.Logger.System("Dynamic configuration reloaded in-memory with zero socket downtime.")
	return nil
}

func getHomeConfigDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".ottergate")
}

func ensureConfigDir(dir string) {
	_ = os.MkdirAll(dir, 0700)
}

func resolveConfigPath(configPath string) string {
	defaultPath := filepath.Join(getHomeConfigDir(), "config.json")
	if configPath == defaultPath {
		if _, err := os.Stat(configPath); os.IsNotExist(err) {
			if _, localErr := os.Stat("config/config.json"); localErr == nil {
				return "config/config.json"
			}
		}
	}
	return configPath
}

func loadConfig(configPath string) (map[string]interface{}, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	var m map[string]interface{}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func saveConfig(configPath string, data map[string]interface{}) error {
	ensureConfigDir(filepath.Dir(configPath))
	bytes, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(configPath, bytes, 0600)
}

func setDeepValue(m map[string]interface{}, path string, value string) {
	parts := strings.Split(path, ".")
	current := m
	for i := 0; i < len(parts)-1; i++ {
		part := parts[i]
		next, ok := current[part]
		if !ok {
			nextMap := make(map[string]interface{})
			current[part] = nextMap
			current = nextMap
		} else {
			nextMap, ok := next.(map[string]interface{})
			if !ok {
				nextMap = make(map[string]interface{})
				current[part] = nextMap
				current = nextMap
			} else {
				current = nextMap
			}
		}
	}

	last := parts[len(parts)-1]
	if value == "true" {
		current[last] = true
	} else if value == "false" {
		current[last] = false
	} else if value == "null" {
		current[last] = nil
	} else if num, err := strconv.Atoi(value); err == nil {
		current[last] = num
	} else if (strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]")) || (strings.HasPrefix(value, "{") && strings.HasSuffix(value, "}")) {
		var jsonVal interface{}
		if err := json.Unmarshal([]byte(value), &jsonVal); err == nil {
			current[last] = jsonVal
		} else {
			current[last] = value
		}
	} else {
		current[last] = value
	}
}

func printUsage() {
	fmt.Printf(`
ottergate core engine (v%s)
Usage: ottergate <command> [options]

Commands:
  init       Initialize the default configuration file at ~/.ottergate/config.json
  start      Boot the routing engine and control plane
  config     Manage configuration state

Config Commands:
  ottergate config view                  Print the current configuration
  ottergate config set <key> <value>       Set a configuration value using dot
                                       Example: ottergate config set port 53
                                       Example: ottergate config set controlPlane.port 8081

Global Options:
  --config, -c  Override path to configuration file (default: ~/.ottergate/config.json)
  --json        Output CLI command results in pure JSON format
`, CLI_VERSION)
	os.Exit(0)
}

func handleInit(configPath string, isJson bool) {
	if _, err := os.Stat(configPath); err == nil {
		if isJson {
			fmt.Println(`{"success":false,"error":"Configuration already exists"}`)
		} else {
			audit.Logger.Error(fmt.Sprintf("Configuration already exists at %s", configPath))
		}
		os.Exit(1)
	}

	defaultConf := map[string]interface{}{
		"port":               53,
		"httpPort":           80,
		"httpsPort":          443,
		"upstreamHttpProxy":  "",
		"upstreamHttpsProxy": "",
		"upstreamNoProxy":    "",
		"fallbackDns":       "1.1.1.1",
		"maxTcpConnections": 100,
		"tcpIdleTimeoutMs":  30000,
		"controlPlane": map[string]interface{}{
			"enabled":    true,
			"socketPath": filepath.Join(os.TempDir(), "ottergate-cp.sock"),
		},
		"firewall": map[string]interface{}{
			"defaultPolicy": "deny",
			"allowlist_ips": []string{},
		},
		"hosts": map[string]interface{}{},
	}

	if err := saveConfig(configPath, defaultConf); err != nil {
		if isJson {
			fmt.Printf("{\"success\":false,\"error\":%q}\n", err.Error())
		} else {
			audit.Logger.Error(fmt.Sprintf("Failed to write configuration file at %s: %s", configPath, err.Error()))
		}
		os.Exit(1)
	}

	if isJson {
		data, _ := json.Marshal(defaultConf)
		fmt.Printf("{\"success\":true,\"action\":\"init\",\"path\":%q,\"config\":%s}\n", configPath, string(data))
	} else {
		audit.Logger.System(fmt.Sprintf("Initialized secure default configuration at %s", configPath))
		audit.Logger.System("Security Notice: Default HTTP/HTTPS ports mapped to 80/443.")
		audit.Logger.System("If executing within a non-root sandbox, mutate config.json to unprivileged ports (e.g. 8080/8443) to prevent EACCES binding faults.")
	}
	os.Exit(0)
}

func handleConfig(configPath string, args []string, isJson bool) {
	if len(args) == 0 {
		printUsage()
	}

	configPath = resolveConfigPath(configPath)

	subCmd := args[0]
	if subCmd == "view" {
		if _, err := os.Stat(configPath); os.IsNotExist(err) {
			if isJson {
				fmt.Println(`{"success":false,"error":"No configuration found. Run init first."}`)
			} else {
				audit.Logger.Error(fmt.Sprintf("No configuration found at %s. Run 'ottergate init' first.", configPath))
			}
			os.Exit(1)
		}

		data, err := os.ReadFile(configPath)
		if err != nil {
			os.Exit(1)
		}

		if isJson {
			var m map[string]interface{}
			_ = json.Unmarshal(data, &m)
			out, _ := json.Marshal(m)
			fmt.Println(string(out))
		} else {
			fmt.Println(string(data))
		}
		os.Exit(0)
	}

	if subCmd == "set" {
		if len(args) < 3 {
			if isJson {
				fmt.Println(`{"success":false,"error":"Missing key or value"}`)
			} else {
				audit.Logger.Error("Usage: ottergate config set <key> <value>")
			}
			os.Exit(1)
		}

		key := args[1]
		value := args[2]

		currentConfig, err := loadConfig(configPath)
		if err != nil {
			if isJson {
				fmt.Printf("{\"success\":false,\"error\":%q}\n", err.Error())
			} else {
				audit.Logger.Error(fmt.Sprintf("Failed to load config at %s: %s (run 'ottergate init' first)", configPath, err.Error()))
			}
			os.Exit(1)
		}

		setDeepValue(currentConfig, key, value)
		if err := saveConfig(configPath, currentConfig); err != nil {
			if isJson {
				fmt.Printf("{\"success\":false,\"error\":%q}\n", err.Error())
			} else {
				audit.Logger.Error(fmt.Sprintf("Failed to save config: %s", err.Error()))
			}
			os.Exit(1)
		}

		if isJson {
			fmt.Printf("{\"success\":true,\"action\":\"set\",\"key\":%q,\"value\":%q}\n", key, value)
		} else {
			audit.Logger.System(fmt.Sprintf("Updated configuration: %s = %s", key, value))
		}
		os.Exit(0)
	}

	printUsage()
}

func startEngine(configPath string, portOverride string, cpPortOverride string) {
	configPath = resolveConfigPath(configPath)

	currentConfig, err := loadConfig(configPath)
	if err != nil {
		audit.Logger.Error(fmt.Sprintf("Failed to load config at %s: %s (run 'ottergate init' first or pass --config)", configPath, err.Error()))
		os.Exit(1)
	}

	if portOverride != "" {
		if port, err := strconv.Atoi(portOverride); err == nil {
			currentConfig["port"] = port
		}
	} else if envPort := os.Getenv("OTTERGATE_PORT"); envPort != "" {
		if port, err := strconv.Atoi(envPort); err == nil {
			currentConfig["port"] = port
		}
	}

	if cpPortOverride != "" {
		cpMap, ok := currentConfig["controlPlane"].(map[string]interface{})
		if !ok {
			cpMap = make(map[string]interface{})
			currentConfig["controlPlane"] = cpMap
		}
		if port, err := strconv.Atoi(cpPortOverride); err == nil {
			cpMap["port"] = port
		}
	}

	if envFallback := os.Getenv("OTTERGATE_FALLBACK_DNS"); envFallback != "" {
		currentConfig["fallbackDns"] = envFallback
	}

	configBytes, err := json.Marshal(currentConfig)
	if err != nil {
		os.Exit(1)
	}

	serverConfig, err := config.ParseServerConfig(configBytes)
	if err != nil {
		audit.Logger.Error(fmt.Sprintf("Configuration Schema Violation: %s", err.Error()))
		os.Exit(1)
	}

	if err := config.LoadClientConfigFiles(configPath, serverConfig); err != nil {
		audit.Logger.System(fmt.Sprintf("Client configuration directory scanner notice: %s", err.Error()))
	}
	if len(serverConfig.Clients) > 0 {
		audit.Logger.System(fmt.Sprintf("Loaded %d client-specific configuration profiles", len(serverConfig.Clients)))
	}

	daemon := &OttergateDaemon{}
	if err := daemon.Start(serverConfig); err != nil {
		audit.Logger.Error(fmt.Sprintf("Fatal bind error during initialization: %s", err.Error()))
		os.Exit(1)
	}

	isCpEnabled := true
	if serverConfig.ControlPlane != nil && serverConfig.ControlPlane.Enabled != nil {
		isCpEnabled = *serverConfig.ControlPlane.Enabled
	}

	var cp *controlplane.ControlPlane
	if isCpEnabled {
		apiKey := ""
		if envKey := os.Getenv("OTTERGATE_API_KEY"); envKey != "" {
			apiKey = envKey
		} else if serverConfig.ControlPlane != nil {
			apiKey = serverConfig.ControlPlane.ApiKey
		}

		isEphemeralKey := false
		if apiKey == "" {
			tokenBytes := make([]byte, 16)
			_, _ = io.ReadFull(rand.Reader, tokenBytes)
			apiKey = hex.EncodeToString(tokenBytes)
			isEphemeralKey = true
		}

		blindIndexSaltBytes := crypto.HKDF(nil, []byte(apiKey), []byte("blind_index_salt_derivation"), 16)
		blindIndexSalt := hex.EncodeToString(blindIndexSaltBytes)

		cpPort := 8080
		socketPath := ""
		var tlsConfig *config.TlsConfig

		if serverConfig.ControlPlane != nil {
			if serverConfig.ControlPlane.Port != 0 {
				cpPort = serverConfig.ControlPlane.Port
			}
			socketPath = serverConfig.ControlPlane.SocketPath
			tlsConfig = serverConfig.ControlPlane.Tls
		}

		cp = controlplane.NewControlPlane(
			cpPort,
			socketPath,
			apiKey,
			blindIndexSalt,
			serverConfig,
			configPath,
			tlsConfig,
		)

		cp.Subscribe(func(newCfg *config.ServerConfig) {
			audit.Logger.System("Applying dynamic configuration update from Control Plane...")
			if err := daemon.UpdateConfig(newCfg); err != nil {
				audit.Logger.Error(fmt.Sprintf("Failed to update daemon with new configuration: %s", err.Error()))
			}
		})

		if err := cp.Start(); err != nil {
			audit.Logger.Error(fmt.Sprintf("Failed to start Control Plane: %s", err.Error()))
			daemon.Stop()
			os.Exit(1)
		}

		if isEphemeralKey {
			audit.Logger.System(fmt.Sprintf("[SECURITY] Generated Ephemeral API Key for this session: %s", apiKey))
			audit.Logger.System("[SECURITY] Do not lose this key. It will not be shown again.")
		} else {
			audit.Logger.System("[SECURITY] Control Plane using static API Key from configuration.")
		}
	}

	audit.Logger.System("Initialization complete. Awaiting connections...")

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	for {
		sig := <-sigChan
		if sig == syscall.SIGHUP {
			audit.Logger.System("SIGHUP received. Reloading configuration from disk...")
			data, err := os.ReadFile(configPath)
			if err != nil {
				audit.Logger.Error(fmt.Sprintf("Failed to read config on SIGHUP: %s", err.Error()))
				continue
			}
			newCfg, err := config.ParseServerConfig(data)
			if err != nil {
				audit.Logger.Error(fmt.Sprintf("Failed to validate config on SIGHUP: %s", err.Error()))
				continue
			}
			_ = config.LoadClientConfigFiles(configPath, newCfg)
			if err := daemon.UpdateConfig(newCfg); err != nil {
				audit.Logger.Error(fmt.Sprintf("Failed to update daemon on SIGHUP: %s", err.Error()))
			}
			if cp != nil {
				cp.UpdateConfig(newCfg)
			}
			continue
		}

		audit.Logger.System(fmt.Sprintf("Interrupt received (%s). Initiating graceful connection draining sequence (10s bounds)...", sig.String()))
		break
	}

	forceExit := time.AfterFunc(10*time.Second, func() {
		audit.Logger.Error("Graceful drain timeout exceeded. Forcing engine termination.")
		os.Exit(1)
	})

	daemon.Stop()
	if cp != nil {
		_ = cp.Stop()
	}

	forceExit.Stop()
	audit.Logger.System("All boundaries offline. Process terminating cleanly.")
	os.Exit(0)
}

func main() {
	var configPath string
	var jsonMode bool
	var portOverride string
	var cpPortOverride string

	defaultConfigPath := filepath.Join(getHomeConfigDir(), "config.json")

	flag.StringVar(&configPath, "config", defaultConfigPath, "Override path to configuration file")
	flag.StringVar(&configPath, "c", defaultConfigPath, "Override path to configuration file (shorthand)")
	flag.BoolVar(&jsonMode, "json", false, "Output CLI command results in pure JSON format")
	flag.StringVar(&portOverride, "port", "", "Override DNS port")
	flag.StringVar(&portOverride, "p", "", "Override DNS port (shorthand)")
	flag.StringVar(&cpPortOverride, "cp-port", "", "Override Control Plane port")

	flag.CommandLine.Usage = printUsage
	flag.Parse()

	args := flag.Args()
	if len(args) == 0 {
		printUsage()
	}

	audit.Logger.SetJsonMode(jsonMode)

	command := args[0]

	switch command {
	case "init":
		handleInit(configPath, jsonMode)
	case "config":
		handleConfig(configPath, args[1:], jsonMode)
	case "start":
		startEngine(configPath, portOverride, cpPortOverride)
	default:
		printUsage()
	}
}
