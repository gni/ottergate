package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"
)

// SanitizeIpForFilename strips dots, colons, and slashes from an IP string,
// and enforces a strict alphanumeric whitelist [a-zA-Z0-9_-] to eliminate path traversal.
// E.g. "172.20.0.101" -> "172200101".
func SanitizeIpForFilename(ipStr string) string {
	clean := strings.TrimSpace(ipStr)
	clean = strings.ReplaceAll(clean, ".", "")
	clean = strings.ReplaceAll(clean, ":", "")
	clean = strings.ReplaceAll(clean, "/", "-")
	clean = strings.ReplaceAll(clean, "\\", "-")
	reg := regexp.MustCompile(`[^a-zA-Z0-9_-]+`)
	clean = reg.ReplaceAllString(clean, "")
	hyphenReg := regexp.MustCompile(`-+`)
	return strings.Trim(hyphenReg.ReplaceAllString(clean, "-"), "-")
}

// FormatClientConfigFilename produces standard filenames like "clientname-172200101.json".
func FormatClientConfigFilename(clientName, clientIP string) string {
	cleanName := strings.ToLower(strings.TrimSpace(clientName))
	reg := regexp.MustCompile(`[^a-z0-9_-]+`)
	cleanName = strings.Trim(reg.ReplaceAllString(cleanName, "-"), "-")
	hyphenReg := regexp.MustCompile(`-+`)
	cleanName = strings.Trim(hyphenReg.ReplaceAllString(cleanName, "-"), "-")
	if cleanName == "" {
		cleanName = "client"
	}
	cleanIP := SanitizeIpForFilename(clientIP)
	if cleanIP == "" {
		cleanIP = "default"
	}
	return fmt.Sprintf("%s-%s.json", cleanName, cleanIP)
}

// DiffClientConfig extracts only the fields and overrides that differ from base ServerConfig.
func DiffClientConfig(base *ServerConfig, client *ClientConfig) *ClientConfig {
	if client == nil {
		return nil
	}

	diff := &ClientConfig{
		Name: strings.TrimSpace(client.Name),
		IP:   strings.TrimSpace(client.IP),
	}

	// 1. Headers: only if specified
	if len(client.Headers) > 0 {
		diff.Headers = make(map[string]string)
		for k, v := range client.Headers {
			if strings.TrimSpace(k) != "" {
				diff.Headers[k] = v
			}
		}
	}

	// 2. Hosts: only include hosts that differ from base
	if len(client.Hosts) > 0 {
		diffHosts := make(map[string]HostConfig)
		for hName, hCfg := range client.Hosts {
			normH := strings.ToLower(strings.TrimRight(strings.TrimSpace(hName), "."))
			if base == nil || base.Hosts == nil {
				diffHosts[normH] = hCfg
				continue
			}
			baseHost, exists := base.Hosts[normH]
			if !exists || !reflect.DeepEqual(baseHost, hCfg) {
				diffHosts[normH] = hCfg
			}
		}
		if len(diffHosts) > 0 {
			diff.Hosts = diffHosts
		}
	}

	// 3. Firewall: only include rules that differ from base
	if client.Firewall != nil {
		cfw := client.Firewall
		diffFw := &FirewallConfig{}
		hasDiff := false

		if base != nil && base.Firewall != nil {
			if cfw.DefaultPolicy != "" && cfw.DefaultPolicy != base.Firewall.DefaultPolicy {
				diffFw.DefaultPolicy = cfw.DefaultPolicy
				hasDiff = true
			}
			diffAllowDomains := differenceSlice(cfw.AllowlistDomains, base.Firewall.AllowlistDomains)
			if len(diffAllowDomains) > 0 {
				diffFw.AllowlistDomains = diffAllowDomains
				hasDiff = true
			}
			diffBlockDomains := differenceSlice(cfw.BlocklistDomains, base.Firewall.BlocklistDomains)
			if len(diffBlockDomains) > 0 {
				diffFw.BlocklistDomains = diffBlockDomains
				hasDiff = true
			}
			diffAllowIps := differenceSlice(cfw.AllowlistIps, base.Firewall.AllowlistIps)
			if len(diffAllowIps) > 0 {
				diffFw.AllowlistIps = diffAllowIps
				hasDiff = true
			}
			diffBlockIps := differenceSlice(cfw.BlocklistIps, base.Firewall.BlocklistIps)
			if len(diffBlockIps) > 0 {
				diffFw.BlocklistIps = diffBlockIps
				hasDiff = true
			}
			diffAllowRanges := differenceSlice(cfw.AllowlistRanges, base.Firewall.AllowlistRanges)
			if len(diffAllowRanges) > 0 {
				diffFw.AllowlistRanges = diffAllowRanges
				hasDiff = true
			}
			diffBlockRanges := differenceSlice(cfw.BlocklistRanges, base.Firewall.BlocklistRanges)
			if len(diffBlockRanges) > 0 {
				diffFw.BlocklistRanges = diffBlockRanges
				hasDiff = true
			}
		} else {
			diffFw = cfw
			hasDiff = true
		}

		if hasDiff {
			diff.Firewall = diffFw
		}
	}

	return diff
}

func differenceSlice(candidate, base []string) []string {
	if len(candidate) == 0 {
		return nil
	}
	baseMap := make(map[string]bool, len(base))
	for _, b := range base {
		baseMap[strings.TrimSpace(b)] = true
	}
	seen := make(map[string]bool)
	var diff []string
	for _, c := range candidate {
		norm := strings.TrimSpace(c)
		if norm != "" && !baseMap[norm] && !seen[norm] {
			seen[norm] = true
			diff = append(diff, c)
		}
	}
	return diff
}

// SaveClientConfigFile saves a client profile into clientsDir using standard filename "clientname-172200101.json".
func SaveClientConfigFile(clientsDir string, base *ServerConfig, client *ClientConfig) (string, error) {
	if client == nil || client.IP == "" {
		return "", fmt.Errorf("client configuration must have a valid IP")
	}

	diff := DiffClientConfig(base, client)
	if diff == nil {
		return "", nil
	}

	if err := os.MkdirAll(clientsDir, 0755); err != nil {
		return "", err
	}

	targetFileName := FormatClientConfigFilename(diff.Name, diff.IP)
	targetFilePath := filepath.Join(clientsDir, targetFileName)

	// Invariant defense: Ensure targetFilePath strictly resolves inside clientsDir (no traversal)
	rel, err := filepath.Rel(clientsDir, targetFilePath)
	if err != nil || strings.HasPrefix(rel, "..") || strings.Contains(rel, "/") || strings.Contains(rel, "\\") {
		return "", fmt.Errorf("security violation: invalid client config filename: %s", targetFileName)
	}

	// Clean up any stale file for this same IP with an older/different name
	sanitizedIp := SanitizeIpForFilename(diff.IP)
	if sanitizedIp != "" && sanitizedIp != "default" {
		if entries, err := os.ReadDir(clientsDir); err == nil {
			for _, entry := range entries {
				if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
					continue
				}
				name := filepath.Base(entry.Name())
				if name == targetFileName {
					continue
				}
				// Check if file matches this IP
				if strings.HasSuffix(name, "-"+sanitizedIp+".json") || name == diff.IP+".json" {
					_ = os.Remove(filepath.Join(clientsDir, name))
				}
			}
		}
	}

	data, err := json.MarshalIndent(diff, "", "  ")
	if err != nil {
		return "", err
	}

	// Atomic write using unique nanosecond suffix and fsync to prevent concurrent race conditions
	tempPath := fmt.Sprintf("%s.tmp.%d.%d", targetFilePath, os.Getpid(), time.Now().UnixNano())
	tempFile, err := os.OpenFile(tempPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return "", err
	}

	if _, err := tempFile.Write(data); err != nil {
		_ = tempFile.Close()
		_ = os.Remove(tempPath)
		return "", err
	}
	_ = tempFile.Sync()
	_ = tempFile.Close()

	if err := os.Rename(tempPath, targetFilePath); err != nil {
		_ = os.Remove(tempPath)
		return "", err
	}

	return targetFileName, nil
}

// SyncAllClientConfigFiles saves all client configs from serverConfig to disk in clientsDir
// and prunes orphaned client configuration files that are no longer present in cfg.Clients.
func SyncAllClientConfigFiles(clientsDir string, cfg *ServerConfig) error {
	if cfg == nil {
		return nil
	}

	if err := os.MkdirAll(clientsDir, 0700); err != nil {
		return err
	}

	activeFiles := make(map[string]bool)
	for key, client := range cfg.Clients {
		cCopy := client
		if cCopy.IP == "" {
			cCopy.IP = key
		}
		if cCopy.Name == "" {
			cCopy.Name = key
		}
		savedFile, err := SaveClientConfigFile(clientsDir, cfg, &cCopy)
		if err != nil {
			return err
		}
		if savedFile != "" {
			activeFiles[savedFile] = true
		}
	}

	// Prune orphaned client config files whose profile was removed
	if entries, err := os.ReadDir(clientsDir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			cleanName := filepath.Base(entry.Name())
			if !activeFiles[cleanName] {
				_ = os.Remove(filepath.Join(clientsDir, cleanName))
			}
		}
	}

	return nil
}

// LoadClientConfigFiles scans the <config_dir>/clients directory for .json files and populates cfg.Clients.
// Enforces security invariants: ignores symlinks, skips files larger than 1MB to prevent DoS, and sanitizes keys.
func LoadClientConfigFiles(configPath string, cfg *ServerConfig) error {
	if cfg == nil || configPath == "" {
		return nil
	}
	clientsDir := filepath.Join(filepath.Dir(configPath), "clients")
	entries, err := os.ReadDir(clientsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	if cfg.Clients == nil {
		cfg.Clients = make(map[string]ClientConfig)
	}

	for _, entry := range entries {
		// Invariant: ignore directories, symlinks, fifos, and non-JSON files
		if entry.IsDir() || !entry.Type().IsRegular() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			continue
		}

		info, err := entry.Info()
		if err != nil || info.Size() > 1024*1024 { // 1MB upper bound per client profile
			continue
		}

		cleanFileName := filepath.Base(entry.Name())
		filePath := filepath.Join(clientsDir, cleanFileName)
		data, err := os.ReadFile(filePath)
		if err != nil {
			continue
		}

		var clientCfg ClientConfig
		if err := json.Unmarshal(data, &clientCfg); err != nil {
			continue
		}

		key := strings.TrimSpace(clientCfg.IP)
		if key == "" {
			key = strings.TrimSuffix(cleanFileName, filepath.Ext(cleanFileName))
		}
		if clientCfg.IP == "" {
			clientCfg.IP = key
		}

		// Prevent key pollution with control characters or path separators
		if strings.ContainsAny(key, "\x00\r\n\t/\\") {
			continue
		}

		cfg.Clients[key] = clientCfg
	}
	return nil
}

