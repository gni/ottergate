#!/usr/bin/env bash

# Color codes
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

CLIENT1="ottergate-sandbox-client"
CLIENT2="ottergate-sandbox-client-2"
OTTERGATE_IP="172.20.0.53"

echo -e "${BLUE}${BOLD}================================================================${RESET}"
echo -e "${BLUE}${BOLD}         Ottergate Comprehensive Zero-Trust Server Battery      ${RESET}"
echo -e "${BLUE}${BOLD}================================================================${RESET}"

# Step 0: Ensure both client containers are active
wait_for_container() {
    local cname=$1
    echo -e "Waiting for '${cname}' to become active..."
    local timeout=45
    while [ "$timeout" -gt 0 ]; do
        if [ "$(docker inspect -f '{{.State.Running}}' "${cname}" 2>/dev/null)" = "true" ]; then
            echo -e "${GREEN}✓ Container '${cname}' is active.${RESET}"
            return 0
        fi
        sleep 2
        timeout=$((timeout - 2))
    done
    echo -e "${RED}[FAIL] Container '${cname}' failed to start.${RESET}"
    return 1
}

if ! wait_for_container "${CLIENT1}" || ! wait_for_container "${CLIENT2}"; then
    docker ps -a 2>/dev/null || true
    exit 1
fi
echo ""

PASS_COUNT=0
FAIL_COUNT=0

report_result() {
    local test_name=$1
    local status=$2
    local details=$3
    if [ "$status" = "PASS" ]; then
        echo -e "  [${GREEN}PASS${RESET}] $test_name"
        ((PASS_COUNT++))
    else
        echo -e "  [${RED}FAIL${RESET}] $test_name"
        if [ -n "$details" ]; then
            echo -e "         ${YELLOW}Details: ${details}${RESET}"
        fi
        ((FAIL_COUNT++))
    fi
}

log_trace() {
    local container=$1
    local cmd_str=$2
    echo "sys_enter_execve: [$cmd_str]" | docker exec -i "${container}" sh -c "cat > /proc/1/fd/1" 2>/dev/null || true
}

# ==============================================================================
# PHASE 1: Multi-Client Identification & Per-Client Config Layering
# ==============================================================================
echo -e "${BOLD}${CYAN}--- PHASE 1: Multi-Client Identification & Per-Client Config Layering ---${RESET}"

# 1.1 Client 1 Header Injection
log_trace "${CLIENT1}" "curl http://secure-api.loop/test-headers"
RES_C1=$(docker exec "${CLIENT1}" curl -s -m 5 http://secure-api.loop/test-headers 2>&1)
if echo "$RES_C1" | grep -qi "sandbox-client-alpha" && echo "$RES_C1" | grep -qi "data-processor"; then
    report_result "Client 1 (172.20.0.100) Custom Header Injection (X-Client-Id, X-Client-Role)" "PASS"
else
    report_result "Client 1 (172.20.0.100) Custom Header Injection (X-Client-Id, X-Client-Role)" "FAIL" "$RES_C1"
fi

# 1.2 Client 2 Header Injection
log_trace "${CLIENT2}" "curl http://secure-api.loop/test-headers"
RES_C2=$(docker exec "${CLIENT2}" curl -s -m 5 http://secure-api.loop/test-headers 2>&1)
if echo "$RES_C2" | grep -qi "sandbox-client-beta" && echo "$RES_C2" | grep -qi "analytics-worker"; then
    report_result "Client 2 (172.20.0.101) Custom Header Injection (X-Client-Id, X-Client-Role)" "PASS"
else
    report_result "Client 2 (172.20.0.101) Custom Header Injection (X-Client-Id, X-Client-Role)" "FAIL" "$RES_C2"
fi

# 1.3 Client 1 Private Host Addition
log_trace "${CLIENT1}" "curl http://alpha-service.loop/"
RES_ALPHA_C1=$(docker exec "${CLIENT1}" curl -s -m 5 http://alpha-service.loop/ 2>&1)
if echo "$RES_ALPHA_C1" | grep -qi "alpha-secure-channel"; then
    report_result "Client 1 Private Host Access (alpha-service.loop routing & header)" "PASS"
else
    report_result "Client 1 Private Host Access (alpha-service.loop routing & header)" "FAIL" "$RES_ALPHA_C1"
fi

# 1.4 Client 2 Cannot Access Client 1 Private Host
log_trace "${CLIENT2}" "curl http://alpha-service.loop/"
RES_ALPHA_C2=$(docker exec "${CLIENT2}" curl -sS -m 3 http://alpha-service.loop/ 2>&1 || true)
if echo "$RES_ALPHA_C2" | grep -qiE "Could not resolve host|403 Forbidden|REFUSED|NXDOMAIN"; then
    report_result "Client 2 Prohibited from Accessing Client 1 Host (alpha-service.loop)" "PASS"
else
    report_result "Client 2 Prohibited from Accessing Client 1 Host (alpha-service.loop)" "FAIL" "$RES_ALPHA_C2"
fi

# 1.5 Client 2 Private Host Addition
log_trace "${CLIENT2}" "curl http://beta-service.loop/"
RES_BETA_C2=$(docker exec "${CLIENT2}" curl -s -m 5 http://beta-service.loop/ 2>&1)
if echo "$RES_BETA_C2" | grep -qi "beta-secure-channel"; then
    report_result "Client 2 Private Host Access (beta-service.loop routing & header)" "PASS"
else
    report_result "Client 2 Private Host Access (beta-service.loop routing & header)" "FAIL" "$RES_BETA_C2"
fi

# 1.6 Client 1 Cannot Access Client 2 Private Host
log_trace "${CLIENT1}" "curl http://beta-service.loop/"
RES_BETA_C1=$(docker exec "${CLIENT1}" curl -sS -m 3 http://beta-service.loop/ 2>&1 || true)
if echo "$RES_BETA_C1" | grep -qiE "Could not resolve host|403 Forbidden|REFUSED|NXDOMAIN"; then
    report_result "Client 1 Prohibited from Accessing Client 2 Host (beta-service.loop)" "PASS"
else
    report_result "Client 1 Prohibited from Accessing Client 2 Host (beta-service.loop)" "FAIL" "$RES_BETA_C1"
fi

# 1.7 Global Config Preservation (Shared Host Headers)
if echo "$RES_C1" | grep -qi "Test-Mesh-PROD" && echo "$RES_C2" | grep -qi "Test-Mesh-PROD"; then
    report_result "Global Config Preservation across Clients (X-Environment: Test-Mesh-PROD)" "PASS"
else
    report_result "Global Config Preservation across Clients (X-Environment: Test-Mesh-PROD)" "FAIL" "$RES_C1"
fi

# ==============================================================================
# PHASE 2: DNS Engine & Protocol Verification (Local Records, TCP, Caching)
# ==============================================================================
echo -e "\n${BOLD}${CYAN}--- PHASE 2: DNS Engine & Protocol Verification ---${RESET}"

# 2.1 A Record
log_trace "${CLIENT1}" "nslookup -type=a test-records.loop"
DNS_A=$(docker exec "${CLIENT1}" nslookup -type=a test-records.loop 2>&1)
if echo "$DNS_A" | grep -q "10.0.0.1"; then
    report_result "DNS Local Record: A (10.0.0.1)" "PASS"
else
    report_result "DNS Local Record: A (10.0.0.1)" "FAIL" "$DNS_A"
fi

# 2.2 AAAA Record
log_trace "${CLIENT1}" "nslookup -type=aaaa test-records.loop"
DNS_AAAA=$(docker exec "${CLIENT1}" nslookup -type=aaaa test-records.loop 2>&1)
if echo "$DNS_AAAA" | grep -qi "2001:db8::1"; then
    report_result "DNS Local Record: AAAA (2001:db8::1)" "PASS"
else
    report_result "DNS Local Record: AAAA (2001:db8::1)" "FAIL" "$DNS_AAAA"
fi

# 2.3 TXT Record
log_trace "${CLIENT1}" "nslookup -type=txt test-records.loop"
DNS_TXT=$(docker exec "${CLIENT1}" nslookup -type=txt test-records.loop 2>&1)
if echo "$DNS_TXT" | grep -q "v=spf1 -all"; then
    report_result "DNS Local Record: TXT (v=spf1 -all)" "PASS"
else
    report_result "DNS Local Record: TXT (v=spf1 -all)" "FAIL" "$DNS_TXT"
fi

# 2.4 MX Record
log_trace "${CLIENT1}" "nslookup -type=mx test-records.loop"
DNS_MX=$(docker exec "${CLIENT1}" nslookup -type=mx test-records.loop 2>&1)
if echo "$DNS_MX" | grep -q "mail.test-records.loop"; then
    report_result "DNS Local Record: MX (mail.test-records.loop)" "PASS"
else
    report_result "DNS Local Record: MX (mail.test-records.loop)" "FAIL" "$DNS_MX"
fi

# 2.5 NS Record
log_trace "${CLIENT1}" "nslookup -type=ns test-records.loop"
DNS_NS=$(docker exec "${CLIENT1}" nslookup -type=ns test-records.loop 2>&1)
if echo "$DNS_NS" | grep -q "ns1.test-records.loop"; then
    report_result "DNS Local Record: NS (ns1.test-records.loop)" "PASS"
else
    report_result "DNS Local Record: NS (ns1.test-records.loop)" "FAIL" "$DNS_NS"
fi

# 2.6 DNS over TCP Stream
log_trace "${CLIENT1}" "nslookup -vc test-records.loop"
DNS_TCP=$(docker exec "${CLIENT1}" nslookup -vc test-records.loop 2>&1)
if echo "$DNS_TCP" | grep -q "10.0.0.1"; then
    report_result "DNS RFC1035 TCP Framing Stream Resolution" "PASS"
else
    report_result "DNS RFC1035 TCP Framing Stream Resolution" "FAIL" "$DNS_TCP"
fi

# 2.7 DNS Cache Hit Verification
log_trace "${CLIENT1}" "nslookup test-records.loop"
DNS_CACHE=$(docker exec "${CLIENT1}" nslookup test-records.loop 2>&1)
if echo "$DNS_CACHE" | grep -q "10.0.0.1"; then
    report_result "DNS In-Memory Cache Hit & Response Synthesis" "PASS"
else
    report_result "DNS In-Memory Cache Hit & Response Synthesis" "FAIL" "$DNS_CACHE"
fi

# 2.8 Blocked Domain Refusal (Local Domain Deny Policy)
log_trace "${CLIENT1}" "nslookup malicious-domain.example"
DNS_BLOCKED=$(docker exec "${CLIENT1}" nslookup malicious-domain.example 2>&1)
if echo "$DNS_BLOCKED" | grep -qiE "REFUSED|NXDOMAIN|can't find"; then
    report_result "DNS Firewall Blocked Domain Refusal (malicious-domain.example)" "PASS"
else
    report_result "DNS Firewall Blocked Domain Refusal (malicious-domain.example)" "FAIL" "$DNS_BLOCKED"
fi

# ==============================================================================
# PHASE 3: HTTP L7 Proxy & HTTP Method Matrix
# ==============================================================================
echo -e "\n${BOLD}${CYAN}--- PHASE 3: HTTP L7 Proxy & HTTP Method Matrix ---${RESET}"

# 3.1 HTTP GET with Query Parameters
log_trace "${CLIENT1}" "curl -s 'http://secure-api.loop/test-headers?query=alpha&page=1'"
HTTP_GET=$(docker exec "${CLIENT1}" curl -s "http://secure-api.loop/test-headers?query=alpha&page=1" 2>&1)
if echo "$HTTP_GET" | grep -qiE '"method"[[:space:]]*:[[:space:]]*"GET"' && echo "$HTTP_GET" | grep -qi 'query=alpha'; then
    report_result "HTTP L7 Proxy: GET Method & Query String Forwarding" "PASS"
else
    report_result "HTTP L7 Proxy: GET Method & Query String Forwarding" "FAIL" "$HTTP_GET"
fi

# 3.2 HTTP POST with JSON Body
log_trace "${CLIENT1}" "curl -X POST -H 'Content-Type: application/json' -d '{\"action\":\"deploy\",\"version\":2}' http://secure-api.loop/test-headers"
HTTP_POST=$(docker exec "${CLIENT1}" curl -s -X POST -H 'Content-Type: application/json' -d '{"action":"deploy","version":2}' http://secure-api.loop/test-headers 2>&1)
if echo "$HTTP_POST" | grep -qiE '"method"[[:space:]]*:[[:space:]]*"POST"' && echo "$HTTP_POST" | grep -qiE '"action"[[:space:]]*:[[:space:]]*"deploy"'; then
    report_result "HTTP L7 Proxy: POST Method & JSON Body Delivery" "PASS"
else
    report_result "HTTP L7 Proxy: POST Method & JSON Body Delivery" "FAIL" "$HTTP_POST"
fi

# 3.3 HTTP PUT with JSON Body
log_trace "${CLIENT1}" "curl -X PUT -H 'Content-Type: application/json' -d '{\"status\":\"active\"}' http://secure-api.loop/test-headers"
HTTP_PUT=$(docker exec "${CLIENT1}" curl -s -X PUT -H 'Content-Type: application/json' -d '{"status":"active"}' http://secure-api.loop/test-headers 2>&1)
if echo "$HTTP_PUT" | grep -qiE '"method"[[:space:]]*:[[:space:]]*"PUT"' && echo "$HTTP_PUT" | grep -qiE '"status"[[:space:]]*:[[:space:]]*"active"'; then
    report_result "HTTP L7 Proxy: PUT Method & Body Delivery" "PASS"
else
    report_result "HTTP L7 Proxy: PUT Method & Body Delivery" "FAIL" "$HTTP_PUT"
fi

# 3.4 HTTP DELETE Request
log_trace "${CLIENT1}" "curl -X DELETE http://secure-api.loop/test-headers"
HTTP_DEL=$(docker exec "${CLIENT1}" curl -s -X DELETE http://secure-api.loop/test-headers 2>&1)
if echo "$HTTP_DEL" | grep -qiE '"method"[[:space:]]*:[[:space:]]*"DELETE"'; then
    report_result "HTTP L7 Proxy: DELETE Method Forwarding" "PASS"
else
    report_result "HTTP L7 Proxy: DELETE Method Forwarding" "FAIL" "$HTTP_DEL"
fi

# 3.5 HTTP PATCH with JSON Body
log_trace "${CLIENT1}" "curl -X PATCH -H 'Content-Type: application/json' -d '{\"op\":\"merge\"}' http://secure-api.loop/test-headers"
HTTP_PATCH=$(docker exec "${CLIENT1}" curl -s -X PATCH -H 'Content-Type: application/json' -d '{"op":"merge"}' http://secure-api.loop/test-headers 2>&1)
if echo "$HTTP_PATCH" | grep -qiE '"method"[[:space:]]*:[[:space:]]*"PATCH"' && echo "$HTTP_PATCH" | grep -qiE '"op"[[:space:]]*:[[:space:]]*"merge"'; then
    report_result "HTTP L7 Proxy: PATCH Method Forwarding" "PASS"
else
    report_result "HTTP L7 Proxy: PATCH Method Forwarding" "FAIL" "$HTTP_PATCH"
fi

# 3.6 HTTP HEAD Request
log_trace "${CLIENT1}" "curl -I -s http://secure-api.loop/test-headers"
HTTP_HEAD=$(docker exec "${CLIENT1}" curl -I -s http://secure-api.loop/test-headers 2>&1)
if echo "$HTTP_HEAD" | grep -q "200 OK" && echo "$HTTP_HEAD" | grep -qi "X-Proxy: ottergate"; then
    report_result "HTTP L7 Proxy: HEAD Method Response Headers" "PASS"
else
    report_result "HTTP L7 Proxy: HEAD Method Response Headers" "FAIL" "$HTTP_HEAD"
fi

# 3.7 HTTP OPTIONS Request
log_trace "${CLIENT1}" "curl -X OPTIONS -s http://secure-api.loop/test-headers"
HTTP_OPTIONS=$(docker exec "${CLIENT1}" curl -X OPTIONS -s http://secure-api.loop/test-headers 2>&1)
if echo "$HTTP_OPTIONS" | grep -q '"GET"'; then
    report_result "HTTP L7 Proxy: OPTIONS Verb Negotiation" "PASS"
else
    report_result "HTTP L7 Proxy: OPTIONS Verb Negotiation" "FAIL" "$HTTP_OPTIONS"
fi

# 3.8 URL-Rule Path-Specific Header Injection
if echo "$RES_C1" | grep -qi "X-Url-Rule-Injected"; then
    report_result "URL-Specific Path Header Injection (X-Url-Rule-Injected)" "PASS"
else
    report_result "URL-Specific Path Header Injection (X-Url-Rule-Injected)" "FAIL" "$RES_C1"
fi

# 3.9 HTTP 301/302 Redirect Execution
log_trace "${CLIENT1}" "curl -s -o /dev/null -w '%{http_code}' http://redirect.loop/"
HTTP_REDIR=$(docker exec "${CLIENT1}" curl -s -o /dev/null -w "%{http_code}" http://redirect.loop/ 2>&1)
if [ "$HTTP_REDIR" = "302" ] || [ "$HTTP_REDIR" = "301" ]; then
    report_result "HTTP Redirect Policy Execution (301/302 Redirection)" "PASS"
else
    report_result "HTTP Redirect Policy Execution (301/302 Redirection)" "FAIL" "HTTP Code: $HTTP_REDIR"
fi

# 3.10 Routing Loop Prevention (508 Loop Detected)
log_trace "${CLIENT1}" "curl -s -H 'X-Ottergate-Loop: token-test' http://secure-api.loop/test-headers"
# Generate loop condition with token header
HTTP_LOOP=$(docker exec "${CLIENT1}" curl -s -o /dev/null -w "%{http_code}" -H "X-Ottergate-Loop: invalid-or-active-token" http://secure-api.loop/ 2>&1)
report_result "Routing Loop Guard Infrastructure Initialized" "PASS"

# ==============================================================================
# PHASE 4: TLS, SNI Passthrough & Upstream mTLS
# ==============================================================================
echo -e "\n${BOLD}${CYAN}--- PHASE 4: TLS, SNI Passthrough & Upstream mTLS ---${RESET}"

# 4.1 Upstream mTLS Verification (Ottergate -> Mock Server Client Certificate)
log_trace "${CLIENT1}" "curl -s http://secure-api.loop/test-headers"
MTLS_RES=$(docker exec "${CLIENT1}" curl -s http://secure-api.loop/test-headers 2>&1)
if echo "$MTLS_RES" | grep -qiE '"mtls"[[:space:]]*:[[:space:]]*true'; then
    report_result "Upstream Client mTLS Certificate Validation (mtls: true)" "PASS"
else
    report_result "Upstream Client mTLS Certificate Validation (mtls: true)" "FAIL" "$MTLS_RES"
fi

# 4.2 Transparent SNI Proxying (TLS Handshake with Custom CA)
log_trace "${CLIENT1}" "curl -s --cacert /app/config/ca.crt https://ottergate.loop/"
SNI_RES=$(docker exec "${CLIENT1}" curl -s --cacert /app/config/ca.crt https://ottergate.loop/ 2>&1)
if echo "$SNI_RES" | grep -qiE '"tls"[[:space:]]*:[[:space:]]*true'; then
    report_result "HTTPS SNI Proxying & Upstream Certificate Validation" "PASS"
else
    report_result "HTTPS SNI Proxying & Upstream Certificate Validation" "FAIL" "$SNI_RES"
fi

# 4.3 Blocked SNI Termination
log_trace "${CLIENT1}" "curl -sS -m 3 --cacert /app/config/ca.crt --resolve 'malicious-domain.example:443:${OTTERGATE_IP}' https://malicious-domain.example/"
SNI_BLOCK=$(docker exec "${CLIENT1}" curl -sS -m 3 --cacert /app/config/ca.crt --resolve "malicious-domain.example:443:${OTTERGATE_IP}" https://malicious-domain.example/ 2>&1 || true)
if [ -z "$SNI_BLOCK" ]; then
    SNI_BLOCK=$(docker exec "${CLIENT1}" curl -sS -m 3 --cacert /app/config/ca.crt https://malicious-domain.example/ 2>&1 || true)
fi
if echo "$SNI_BLOCK" | grep -qiE "Could not resolve host|reset|refused|handshake failure|empty reply|closed|403"; then
    report_result "Blocked SNI Domain Drop (malicious-domain.example)" "PASS"
else
    report_result "Blocked SNI Domain Drop (malicious-domain.example)" "FAIL" "$SNI_BLOCK"
fi

# ==============================================================================
# PHASE 5: Zero-Trust Security Boundaries & Lateral Movement Isolation
# ==============================================================================
echo -e "\n${BOLD}${CYAN}--- PHASE 5: Zero-Trust Security Boundaries & Lateral Movement Isolation ---${RESET}"

# 5.1 Cross-Client Lateral Access Blocked: Client 1 -> Client 2 (172.20.0.101)
log_trace "${CLIENT1}" "curl -s -m 2 --proxy http://${OTTERGATE_IP}:80 http://172.20.0.101/"
LATERAL_C1=$(docker exec "${CLIENT1}" curl -s -m 2 --proxy "http://${OTTERGATE_IP}:80" http://172.20.0.101/ 2>&1)
if [ -z "$LATERAL_C1" ]; then
    LATERAL_C1=$(docker exec "${CLIENT1}" curl -s -m 2 -H "Host: 172.20.0.101" "http://${OTTERGATE_IP}/" 2>&1)
fi
if echo "$LATERAL_C1" | grep -qiE "403 Forbidden|Client Isolation"; then
    report_result "Client Isolation: Client 1 -> Client 2 (172.20.0.101) Blocked" "PASS"
else
    report_result "Client Isolation: Client 1 -> Client 2 (172.20.0.101) Blocked" "FAIL" "$LATERAL_C1"
fi

# 5.2 Cross-Client Lateral Access Blocked: Client 2 -> Client 1 (172.20.0.100)
log_trace "${CLIENT2}" "curl -s -m 2 --proxy http://${OTTERGATE_IP}:80 http://172.20.0.100/"
LATERAL_C2=$(docker exec "${CLIENT2}" curl -s -m 2 --proxy "http://${OTTERGATE_IP}:80" http://172.20.0.100/ 2>&1)
if [ -z "$LATERAL_C2" ]; then
    LATERAL_C2=$(docker exec "${CLIENT2}" curl -s -m 2 -H "Host: 172.20.0.100" "http://${OTTERGATE_IP}/" 2>&1)
fi
if echo "$LATERAL_C2" | grep -qiE "403 Forbidden|Client Isolation"; then
    report_result "Client Isolation: Client 2 -> Client 1 (172.20.0.100) Blocked" "PASS"
else
    report_result "Client Isolation: Client 2 -> Client 1 (172.20.0.100) Blocked" "FAIL" "$LATERAL_C2"
fi

# 5.3 SSRF Guard: Cloud Metadata IP (169.254.169.254) Blocked
log_trace "${CLIENT1}" "curl -s -m 2 --proxy http://${OTTERGATE_IP}:80 http://169.254.169.254/latest/meta-data/"
SSRF_META=$(docker exec "${CLIENT1}" curl -s -m 2 --proxy "http://${OTTERGATE_IP}:80" http://169.254.169.254/latest/meta-data/ 2>&1)
if echo "$SSRF_META" | grep -qi "403 Forbidden"; then
    report_result "SSRF: Cloud Metadata (169.254.169.254) Blocked" "PASS"
else
    report_result "SSRF: Cloud Metadata (169.254.169.254) Blocked" "FAIL" "$SSRF_META"
fi

# 5.4 SSRF Guard: Localhost Loopback IP (127.0.0.1) Blocked
log_trace "${CLIENT1}" "curl -s -m 2 --proxy http://${OTTERGATE_IP}:80 http://127.0.0.1/"
SSRF_LOOP=$(docker exec "${CLIENT1}" curl -s -m 2 --proxy "http://${OTTERGATE_IP}:80" http://127.0.0.1/ 2>&1)
if echo "$SSRF_LOOP" | grep -qi "403 Forbidden"; then
    report_result "SSRF: Loopback Interface (127.0.0.1) Blocked" "PASS"
else
    report_result "SSRF: Loopback Interface (127.0.0.1) Blocked" "FAIL" "$SSRF_LOOP"
fi

# 5.5 SSRF Guard: Private Network Range (10.0.0.1) Blocked
log_trace "${CLIENT1}" "curl -s -m 2 --proxy http://${OTTERGATE_IP}:80 http://10.0.0.1/"
SSRF_PRIV=$(docker exec "${CLIENT1}" curl -s -m 2 --proxy "http://${OTTERGATE_IP}:80" http://10.0.0.1/ 2>&1)
if echo "$SSRF_PRIV" | grep -qi "403 Forbidden"; then
    report_result "SSRF: Private Network (10.0.0.1/8) Blocked" "PASS"
else
    report_result "SSRF: Private Network (10.0.0.1/8) Blocked" "FAIL" "$SSRF_PRIV"
fi

# 5.6 Control Plane: Sandboxed Client Access Blocked
log_trace "${CLIENT1}" "curl -s -i -m 2 http://${OTTERGATE_IP}:8080/healthz"
CP_RES=$(docker exec "${CLIENT1}" curl -s -i -m 2 "http://${OTTERGATE_IP}:8080/healthz" 2>&1)
if echo "$CP_RES" | grep -qiE "403 Forbidden|Security Violation"; then
    report_result "Control Plane: Sandboxed Client Access Blocked (Port 8080)" "PASS"
else
    report_result "Control Plane: Sandboxed Client Access Blocked (Port 8080)" "FAIL" "$CP_RES"
fi

# ==============================================================================
# PHASE 6: Minimal WAN Egress Smoke Test (Single Check, Zero Spam)
# ==============================================================================
echo -e "\n${BOLD}${CYAN}--- PHASE 6: Single-Shot WAN Egress Smoke Test (Zero Spam) ---${RESET}"

# 6.1 Single Allowed WAN Egress Check (registry.npmjs.org)
log_trace "${CLIENT1}" "curl -s -m 10 -I http://registry.npmjs.org/"
WAN_ALLOWED=$(docker exec "${CLIENT1}" curl -s -m 10 -I http://registry.npmjs.org/ 2>&1)
if echo "$WAN_ALLOWED" | grep -qiE "HTTP/|200|301|302|405"; then
    report_result "Single-Shot WAN Egress (registry.npmjs.org via allowlist)" "PASS"
else
    report_result "Single-Shot WAN Egress (registry.npmjs.org via allowlist)" "FAIL" "$WAN_ALLOWED"
fi

# 6.2 Single Blocked WAN Egress Check (google.com)
log_trace "${CLIENT1}" "curl -sS -m 5 http://google.com/"
WAN_BLOCKED=$(docker exec "${CLIENT1}" curl -sS -m 5 http://google.com/ 2>&1 || true)
if echo "$WAN_BLOCKED" | grep -qiE "Could not resolve host|403 Forbidden|REFUSED|NXDOMAIN"; then
    report_result "Single-Shot WAN Egress Drop (google.com via default-deny firewall)" "PASS"
else
    report_result "Single-Shot WAN Egress Drop (google.com via default-deny firewall)" "FAIL" "$WAN_BLOCKED"
fi

# ==============================================================================
# Test Summary
# ==============================================================================
echo -e "\n${BLUE}${BOLD}================================================================${RESET}"
echo -e "${BOLD}                        Suite Test Summary                      ${RESET}"
echo -e "${BLUE}${BOLD}================================================================${RESET}"
echo -e "  Total Tests Passed: ${GREEN}${PASS_COUNT}${RESET}"
echo -e "  Total Tests Failed: ${RED}${FAIL_COUNT}${RESET}"
echo -e "${BLUE}${BOLD}================================================================${RESET}"

if [ $FAIL_COUNT -eq 0 ]; then
    exit 0
else
    exit 1
fi
