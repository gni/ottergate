package audit

import (
	"testing"
	"time"
)

func TestLogBufferAddAndGet(t *testing.T) {
	b := &LogBuffer{
		events: make([]LogEvent, 0, 3),
		max:    3,
	}

	e1 := LogEvent{Timestamp: time.Now(), Type: "system", Details: "init 1"}
	e2 := LogEvent{Timestamp: time.Now(), Type: "system", Details: "init 2"}
	e3 := LogEvent{Timestamp: time.Now(), Type: "system", Details: "init 3"}
	e4 := LogEvent{Timestamp: time.Now(), Type: "system", Details: "init 4"}

	// 1. Initial empty checks
	if len(b.GetEvents()) != 0 {
		t.Error("expected empty log buffer on initialization")
	}

	// 2. Add elements under capacity
	b.Add(e1)
	b.Add(e2)

	events := b.GetEvents()
	if len(events) != 2 {
		t.Fatalf("expected 2 elements in buffer, got %d", len(events))
	}

	// Verify reverse-chronological order (newest first)
	if events[0].Details != "init 2" || events[1].Details != "init 1" {
		t.Error("expected reverse-chronological order in GetEvents")
	}

	// 3. Add to exceed capacity (should evict e1)
	b.Add(e3)
	b.Add(e4)

	eventsAfterCap := b.GetEvents()
	if len(eventsAfterCap) != 3 {
		t.Fatalf("expected buffer size capped at 3, got %d", len(eventsAfterCap))
	}

	// Verify oldest (e1) was evicted, and order is newest-first (e4, e3, e2)
	if eventsAfterCap[0].Details != "init 4" || eventsAfterCap[1].Details != "init 3" || eventsAfterCap[2].Details != "init 2" {
		t.Errorf("unexpected elements order after capacity eviction: %v", eventsAfterCap)
	}
}

func TestClientRegistryActivity(t *testing.T) {
	registry := &ClientRegistry{
		clients: make(map[string]*ClientInfo),
	}

	now := time.Now()
	registry.RecordClientActivity("172.20.0.10", false, now)
	registry.RecordClientActivity("172.20.0.10", true, now.Add(time.Second))

	if !registry.IsKnownClient("172.20.0.10") {
		t.Error("expected 172.20.0.10 to be a known client")
	}
	if registry.IsKnownClient("172.20.0.99") {
		t.Error("expected 172.20.0.99 to NOT be a known client")
	}

	clients := registry.GetClients()
	if len(clients) != 1 {
		t.Fatalf("expected 1 client, got %d", len(clients))
	}
	c := clients[0]
	if c.IP != "172.20.0.10" {
		t.Errorf("expected IP 172.20.0.10, got %s", c.IP)
	}
	if c.TotalRequests != 2 {
		t.Errorf("expected 2 total requests, got %d", c.TotalRequests)
	}
	if c.BlockedRequests != 1 {
		t.Errorf("expected 1 blocked request, got %d", c.BlockedRequests)
	}
	if !c.Isolated {
		t.Error("expected client to have isolated=true")
	}
}

func TestClientRegistryCapEviction(t *testing.T) {
	registry := &ClientRegistry{
		clients:    make(map[string]*ClientInfo),
		maxClients: 2,
	}

	t0 := time.Now()
	registry.RecordClientActivity("172.20.0.1", false, t0)
	registry.RecordClientActivity("172.20.0.2", false, t0.Add(time.Second))

	if len(registry.GetClients()) != 2 {
		t.Fatalf("expected 2 clients, got %d", len(registry.GetClients()))
	}

	// Adding third client should evict oldest (172.20.0.1)
	registry.RecordClientActivity("172.20.0.3", false, t0.Add(2*time.Second))

	if len(registry.GetClients()) != 2 {
		t.Fatalf("expected capped at 2 clients, got %d", len(registry.GetClients()))
	}
	if registry.IsKnownClient("172.20.0.1") {
		t.Error("expected oldest client 172.20.0.1 to be evicted")
	}
	if !registry.IsKnownClient("172.20.0.2") || !registry.IsKnownClient("172.20.0.3") {
		t.Error("expected recent clients 172.20.0.2 and 172.20.0.3 to remain")
	}
}

func TestAuditLoggerHTTPFormatting(t *testing.T) {
	logger := &AuditLogger{
		isTestEnv: true,
	}

	// Clear GlobalBuffer
	GlobalBuffer.mu.Lock()
	GlobalBuffer.events = nil
	GlobalBuffer.mu.Unlock()

	// 1. Standard origin-form path
	logger.HTTP("192.168.1.1", "GET", "control-plane", "/api/v1/config", 200, "Config retrieved")
	events := GlobalBuffer.GetEvents()
	if len(events) == 0 {
		t.Fatalf("expected log event recorded")
	}
	expected1 := "GET control-plane/api/v1/config status 200 | forwarded to Config retrieved"
	if events[0].Details != expected1 {
		t.Errorf("expected %q, got %q", expected1, events[0].Details)
	}

	// 2. Absolute URL (forward proxy mode) with host
	logger.HTTP("172.20.0.100", "GET", "172.20.0.101", "http://172.20.0.101/", 403, "Blocked: Client Isolation Policy Violation")
	events = GlobalBuffer.GetEvents()
	expected2 := "GET 172.20.0.101 http://172.20.0.101/ status 403 | Blocked: Client Isolation Policy Violation"
	if events[0].Details != expected2 {
		t.Errorf("expected %q, got %q", expected2, events[0].Details)
	}

	// 3. TLS-SNI port formatting
	logger.HTTP("172.20.0.100", "TLS-SNI", "ottergate.loop", ":443", 200, "Tunneled")
	events = GlobalBuffer.GetEvents()
	expected3 := "TLS-SNI ottergate.loop:443 status 200 | Tunneled"
	if events[0].Details != expected3 {
		t.Errorf("expected %q, got %q", expected3, events[0].Details)
	}
}


