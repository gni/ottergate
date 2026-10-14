package config

import (
	"testing"
)

func TestValidateTcpIdleTimeoutMs(t *testing.T) {
	baseCfg := func(timeout int) *ServerConfig {
		return &ServerConfig{
			Port:             53,
			FallbackDns:      "1.1.1.1",
			TcpIdleTimeoutMs: timeout,
			Hosts:            map[string]HostConfig{},
		}
	}

	// 0 should be valid (unlimited)
	cfg0 := baseCfg(0)
	if err := ValidateServerConfig(cfg0); err != nil {
		t.Errorf("expected 0 to be valid (unlimited), got error: %v", err)
	}

	// -1 should be valid (unlimited) and normalized to 0
	cfgNeg1 := baseCfg(-1)
	if err := ValidateServerConfig(cfgNeg1); err != nil {
		t.Errorf("expected -1 to be valid (unlimited), got error: %v", err)
	}
	if cfgNeg1.TcpIdleTimeoutMs != 0 {
		t.Errorf("expected -1 to be normalized to 0, got: %d", cfgNeg1.TcpIdleTimeoutMs)
	}

	// Valid positive timeout (>= 1000)
	cfgValid := baseCfg(15000)
	if err := ValidateServerConfig(cfgValid); err != nil {
		t.Errorf("expected 15000 to be valid, got error: %v", err)
	}

	// Invalid negative timeout (< -1)
	cfgInvalidNeg := baseCfg(-2)
	if err := ValidateServerConfig(cfgInvalidNeg); err == nil {
		t.Errorf("expected error for -2, got nil")
	}

	// Invalid positive timeout (< 1000)
	cfgInvalidSmall := baseCfg(500)
	if err := ValidateServerConfig(cfgInvalidSmall); err == nil {
		t.Errorf("expected error for 500, got nil")
	}
}
