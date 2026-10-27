package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSanitizeIpForFilename(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"172.20.0.101", "172200101"},
		{"10.0.0.1", "10001"},
		{"192.168.1.5", "19216815"},
		{"2001:db8::1", "2001db81"},
		{" 172.20.0.100 ", "172200100"},
		{"10.0.0.0/24", "10000-24"},
	}

	for _, tc := range tests {
		actual := SanitizeIpForFilename(tc.input)
		if actual != tc.expected {
			t.Errorf("SanitizeIpForFilename(%q) = %q; expected %q", tc.input, actual, tc.expected)
		}
	}
}

func TestFormatClientConfigFilename(t *testing.T) {
	tests := []struct {
		name     string
		ip       string
		expected string
	}{
		{"clientname", "172.20.0.101", "clientname-172200101.json"},
		{"sandbox-client-alpha", "172.20.0.100", "sandbox-client-alpha-172200100.json"},
		{"My Custom Client!", "10.0.0.5", "my-custom-client-10005.json"},
		{"", "172.20.0.101", "client-172200101.json"},
		{"worker_node_1", "192.168.1.20", "worker_node_1-192168120.json"},
		{"../../evil/path", "../../etc/passwd", "evil-path-etc-passwd.json"},
		{"name\x00with\x00nulls", "10.0.0.1", "name-with-nulls-10001.json"},
		{"back\\slash", "10.0.0.2", "back-slash-10002.json"},
	}

	for _, tc := range tests {
		actual := FormatClientConfigFilename(tc.name, tc.ip)
		if actual != tc.expected {
			t.Errorf("FormatClientConfigFilename(%q, %q) = %q; expected %q", tc.name, tc.ip, actual, tc.expected)
		}
	}
}

func TestDiffClientConfig(t *testing.T) {
	base := &ServerConfig{
		Hosts: map[string]HostConfig{
			"shared.loop": {
				Records: []DnsRecord{{Type: "A", Address: "1.2.3.4"}},
			},
		},
		Firewall: &FirewallConfig{
			DefaultPolicy:    "deny",
			AllowlistDomains: []string{"github.com", "shared.loop"},
		},
	}

	client := &ClientConfig{
		Name: "test-client",
		IP:   "172.20.0.105",
		Headers: map[string]string{
			"X-Custom": "val",
		},
		Hosts: map[string]HostConfig{
			"shared.loop": {
				Records: []DnsRecord{{Type: "A", Address: "1.2.3.4"}},
			},
			"private.loop": {
				Records: []DnsRecord{{Type: "A", Address: "5.6.7.8"}},
			},
		},
		Firewall: &FirewallConfig{
			DefaultPolicy:    "deny",
			AllowlistDomains: []string{"github.com", "shared.loop", "private.loop"},
			BlocklistIps:     []string{"9.9.9.9"},
		},
	}

	diff := DiffClientConfig(base, client)
	if diff == nil {
		t.Fatalf("expected non-nil diff")
	}

	if diff.Name != "test-client" || diff.IP != "172.20.0.105" {
		t.Errorf("unexpected name/ip: %s / %s", diff.Name, diff.IP)
	}

	// Host shared.loop identical to base should be omitted
	if _, exists := diff.Hosts["shared.loop"]; exists {
		t.Errorf("expected shared.loop to be omitted from diff")
	}

	// Host private.loop should be retained
	if _, exists := diff.Hosts["private.loop"]; !exists {
		t.Errorf("expected private.loop to be preserved in diff")
	}

	// Firewall allowlist should only have private.loop
	if len(diff.Firewall.AllowlistDomains) != 1 || diff.Firewall.AllowlistDomains[0] != "private.loop" {
		t.Errorf("expected diff firewall to contain only private.loop, got: %v", diff.Firewall.AllowlistDomains)
	}

	// Headers should be preserved
	if diff.Headers["X-Custom"] != "val" {
		t.Errorf("expected header X-Custom to be preserved")
	}
}

func TestSaveAndSyncClientConfigFiles(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "ottergate-client-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	base := &ServerConfig{
		Hosts: map[string]HostConfig{},
		Clients: map[string]ClientConfig{
			"172.20.0.100": {
				Name: "alpha-client",
				IP:   "172.20.0.100",
				Headers: map[string]string{
					"X-Role": "alpha",
				},
			},
			"172.20.0.101": {
				Name: "beta-client",
				IP:   "172.20.0.101",
				Headers: map[string]string{
					"X-Role": "beta",
				},
			},
		},
	}

	// Test SyncAllClientConfigFiles
	err = SyncAllClientConfigFiles(tempDir, base)
	if err != nil {
		t.Fatalf("SyncAllClientConfigFiles failed: %v", err)
	}

	alphaFile := filepath.Join(tempDir, "alpha-client-172200100.json")
	if _, err := os.Stat(alphaFile); os.IsNotExist(err) {
		t.Errorf("expected file %s to exist", alphaFile)
	}

	betaFile := filepath.Join(tempDir, "beta-client-172200101.json")
	if _, err := os.Stat(betaFile); os.IsNotExist(err) {
		t.Errorf("expected file %s to exist", betaFile)
	}

	// Test SaveClientConfigFile with name update cleans up older file
	updatedAlpha := ClientConfig{
		Name: "alpha-client-v2",
		IP:   "172.20.0.100",
		Headers: map[string]string{
			"X-Role": "alpha-super",
		},
	}
	newFile, err := SaveClientConfigFile(tempDir, base, &updatedAlpha)
	if err != nil {
		t.Fatalf("SaveClientConfigFile failed: %v", err)
	}
	if newFile != "alpha-client-v2-172200100.json" {
		t.Errorf("expected filename alpha-client-v2-172200100.json, got %s", newFile)
	}

	// Old file should be deleted
	if _, err := os.Stat(alphaFile); !os.IsNotExist(err) {
		t.Errorf("expected old file %s to be cleaned up", alphaFile)
	}

	// New file should exist
	if _, err := os.Stat(filepath.Join(tempDir, newFile)); os.IsNotExist(err) {
		t.Errorf("expected new file %s to exist", newFile)
	}

	// Test pruning: delete beta client from base and sync again
	delete(base.Clients, "172.20.0.101")
	err = SyncAllClientConfigFiles(tempDir, base)
	if err != nil {
		t.Fatalf("SyncAllClientConfigFiles failed: %v", err)
	}
	if _, err := os.Stat(betaFile); !os.IsNotExist(err) {
		t.Errorf("expected pruned beta file %s to be deleted from disk", betaFile)
	}
}

func TestClientConfigSecurityAndSymlinkDefense(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "ottergate-security-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	clientsDir := filepath.Join(tempDir, "clients")
	if err := os.MkdirAll(clientsDir, 0700); err != nil {
		t.Fatalf("failed to create clients dir: %v", err)
	}

	// 1. Create a legitimate client file
	legitCfg := ClientConfig{
		Name: "legit-client",
		IP:   "172.20.0.110",
		Headers: map[string]string{
			"X-Secure": "true",
		},
	}
	base := &ServerConfig{Hosts: map[string]HostConfig{}}
	savedName, err := SaveClientConfigFile(clientsDir, base, &legitCfg)
	if err != nil {
		t.Fatalf("SaveClientConfigFile failed: %v", err)
	}

	// Verify file mode is 0644 (owner write, readable)
	fi, err := os.Stat(filepath.Join(clientsDir, savedName))
	if err != nil {
		t.Fatalf("failed to stat saved file: %v", err)
	}
	if fi.Mode().Perm() != 0644 {
		t.Errorf("expected file mode 0644, got: %o", fi.Mode().Perm())
	}

	// 2. Create a symlink pointing outside (e.g. to /etc/hosts)
	symlinkPath := filepath.Join(clientsDir, "symlink-client-172200199.json")
	_ = os.Symlink("/etc/hosts", symlinkPath)

	// 3. Create an oversized dummy file (> 1MB)
	oversizedPath := filepath.Join(clientsDir, "oversized-client-172200198.json")
	bigData := make([]byte, 1024*1024+10)
	_ = os.WriteFile(oversizedPath, bigData, 0600)

	// 4. Test loading: symlinks and oversized files must be ignored
	cfg := &ServerConfig{
		Hosts:   map[string]HostConfig{},
		Clients: map[string]ClientConfig{},
	}
	fakeConfigPath := filepath.Join(tempDir, "config.json")
	if err := LoadClientConfigFiles(fakeConfigPath, cfg); err != nil {
		t.Fatalf("LoadClientConfigFiles returned error: %v", err)
	}

	// Legit client must be loaded
	if _, ok := cfg.Clients["172.20.0.110"]; !ok {
		t.Errorf("expected legit client 172.20.0.110 to be loaded")
	}

	// Symlink must NOT be loaded
	if _, ok := cfg.Clients["172.20.0.199"]; ok {
		t.Errorf("symlink was incorrectly loaded into config")
	}

	// Oversized file must NOT be loaded
	if _, ok := cfg.Clients["172.20.0.198"]; ok {
		t.Errorf("oversized file was incorrectly loaded into config")
	}
}
