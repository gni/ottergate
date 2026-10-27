package audit

import (
	"net"
	"strings"
	"sync"
	"time"
)

type LogEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Type      string    `json:"type"`       // "dns", "http", "firewall", "command", "system", "error"
	ClientIP  string    `json:"client_ip"`
	Details   string    `json:"details"`
	Status    string    `json:"status"`     // "allow", "deny", "info", "error"
	Target    string    `json:"target"`
}

type ClientInfo struct {
	IP              string    `json:"ip"`
	Name            string    `json:"name"`
	FirstSeen       time.Time `json:"first_seen"`
	LastSeen        time.Time `json:"last_seen"`
	TotalRequests   uint64    `json:"total_requests"`
	BlockedRequests uint64    `json:"blocked_requests"`
	Isolated        bool      `json:"isolated"`
	Status          string    `json:"status"`
}

type ClientRegistry struct {
	mu         sync.RWMutex
	clients    map[string]*ClientInfo
	maxClients int
}

var GlobalClientRegistry = &ClientRegistry{
	clients:    make(map[string]*ClientInfo),
	maxClients: 10000,
}

func cleanIP(raw string) string {
	trimmed := strings.Trim(strings.TrimSpace(raw), "[]")
	if idx := strings.Index(trimmed, "%"); idx != -1 {
		trimmed = trimmed[:idx]
	}
	if parsed := net.ParseIP(trimmed); parsed != nil {
		if ip4 := parsed.To4(); ip4 != nil {
			return ip4.String()
		}
		return parsed.String()
	}
	return trimmed
}

func (r *ClientRegistry) RecordClientActivity(clientIp string, isBlocked bool, timestamp time.Time) {
	clientIp = cleanIP(clientIp)
	if clientIp == "" || clientIp == "127.0.0.1" || clientIp == "::1" || clientIp == "localhost" || clientIp == "0.0.0.0" || clientIp == "system" || clientIp == "gateway" || strings.HasPrefix(clientIp, "192.0.2.") {
		return
	}
	if timestamp.IsZero() {
		timestamp = time.Now()
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	c, exists := r.clients[clientIp]
	if !exists {
		max := r.maxClients
		if max <= 0 {
			max = 10000
		}
		if len(r.clients) >= max {
			var oldestIp string
			var oldestTime time.Time
			first := true
			for ip, info := range r.clients {
				if first || info.LastSeen.Before(oldestTime) {
					oldestTime = info.LastSeen
					oldestIp = ip
					first = false
				}
			}
			if oldestIp != "" {
				delete(r.clients, oldestIp)
			}
		}

		name := clientIp
		if ResolveIP != nil {
			if resolved := ResolveIP(clientIp); resolved != "" {
				name = resolved
			}
		}
		if name == clientIp {
			name = "sandbox-" + strings.ReplaceAll(strings.ReplaceAll(clientIp, ".", "-"), ":", "-")
		}
		c = &ClientInfo{
			IP:        clientIp,
			Name:      name,
			FirstSeen: timestamp,
			Isolated:  true,
			Status:    "active",
		}
		r.clients[clientIp] = c
	} else if ResolveIP != nil && (c.Name == c.IP || strings.HasPrefix(c.Name, "sandbox-")) {
		if resolved := ResolveIP(clientIp); resolved != "" {
			c.Name = resolved
		}
	}

	c.LastSeen = timestamp
	c.TotalRequests++
	if isBlocked {
		c.BlockedRequests++
	}
	c.Status = "active"
}

func (r *ClientRegistry) GetClients() []ClientInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()

	res := make([]ClientInfo, 0, len(r.clients))
	for _, c := range r.clients {
		res = append(res, *c)
	}
	return res
}

func (r *ClientRegistry) IsKnownClient(ip string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if _, exists := r.clients[ip]; exists {
		return true
	}
	cleaned := cleanIP(ip)
	_, exists := r.clients[cleaned]
	return exists
}

type LogBuffer struct {
	mu     sync.RWMutex
	events []LogEvent
	max    int
}

var GlobalBuffer = &LogBuffer{
	events: make([]LogEvent, 0, 1000),
	max:    1000,
}

func (b *LogBuffer) Add(e LogEvent) {
	b.mu.Lock()
	if len(b.events) >= b.max {
		copy(b.events, b.events[1:])
		b.events[len(b.events)-1] = e
	} else {
		b.events = append(b.events, e)
	}
	b.mu.Unlock()

	if e.Target != "control-plane" && e.Type != "system" && e.Type != "error" && e.Type != "dns" && e.Type != "localdns" {
		GlobalClientRegistry.RecordClientActivity(e.ClientIP, e.Status == "deny", e.Timestamp)
	}
}

func (b *LogBuffer) GetEvents() []LogEvent {
	b.mu.RLock()
	defer b.mu.RUnlock()

	// Return a copy in reverse order (newest first for standard dashboards)
	length := len(b.events)
	res := make([]LogEvent, length)
	for i := 0; i < length; i++ {
		res[i] = b.events[length-1-i]
	}
	return res
}
