#!/bin/bash
set -e

echo "[dind-entrypoint] Purging stale process locks..."
rm -f /var/run/docker.pid /var/run/docker/containerd/containerd.pid

echo "[dind-entrypoint] Bootstrapping gVisor telemetry directories..."
mkdir -p /var/log/gvisor
chmod 0777 /var/log/gvisor
chmod -R a+r /app/config 2>/dev/null || true

echo "[dind-entrypoint] Starting nested Docker daemon..."
dockerd-entrypoint.sh &
DOCKERD_PID=$!

trap 'echo "[dind-entrypoint] Intercepted stop signal. Gracefully draining inner dockerd..."; kill -TERM $DOCKERD_PID; wait $DOCKERD_PID; exit 0' SIGTERM SIGINT

echo "[dind-entrypoint] Waiting for Docker daemon to initialize..."
timeout=30
while ! docker info >/dev/null 2>&1; do
    timeout=$((timeout - 1))
    if [ "$timeout" -le 0 ]; then
        echo "[dind-entrypoint] ERROR: Docker daemon failed to start within 30 seconds."
        exit 1
    fi
    sleep 1
done
echo "[dind-entrypoint] Docker daemon is up and running!"

echo "[dind-entrypoint] Verifying available Docker runtimes:"
docker info | grep -E "Runtimes|runsc|crun" || true
# Ensure resolv.conf exists and is a valid file pointing to Ottergate DNS
if [ -d /app/config/resolv.conf ]; then
    echo "[dind-entrypoint] Cleaning up incorrect directory at /app/config/resolv.conf..."
    rm -rf /app/config/resolv.conf
fi

if [ ! -f /app/config/resolv.conf ]; then
    echo "[dind-entrypoint] Creating resolv.conf pointing to Ottergate DNS..."
    echo "nameserver 172.20.0.53" > /app/config/resolv.conf
fi

if [ ! -f /app/config/ca.crt ]; then
    echo "[dind-entrypoint] Generating test TLS certificates..."
    
    SRV_EXT_FILE=$(mktemp)
    CLI_EXT_FILE=$(mktemp)
    chmod 0600 "$SRV_EXT_FILE" "$CLI_EXT_FILE"
    
    printf "subjectAltName=DNS:ottergate.loop,DNS:*.ottergate.loop,IP:172.21.0.100" > "$SRV_EXT_FILE"
    printf "subjectAltName=DNS:client.test.local" > "$CLI_EXT_FILE"

    openssl req -x509 -new -nodes -keyout /app/config/ca.key -sha256 -days 365 -out /app/config/ca.crt -subj "/CN=Test CA"
    
    openssl req -new -nodes -keyout /app/config/server.key -out /app/config/server.csr -subj "/CN=ottergate.loop"
    openssl x509 -req -in /app/config/server.csr -CA /app/config/ca.crt -CAkey /app/config/ca.key -CAcreateserial -out /app/config/server.crt -days 365 -sha256 -extfile "$SRV_EXT_FILE"
    
    openssl req -new -nodes -keyout /app/config/client.key -out /app/config/client.csr -subj "/CN=client.test.local"
    openssl x509 -req -in /app/config/client.csr -CA /app/config/ca.crt -CAkey /app/config/ca.key -CAcreateserial -out /app/config/client.crt -days 365 -sha256 -extfile "$CLI_EXT_FILE"

    rm -f "$SRV_EXT_FILE" "$CLI_EXT_FILE"
fi

mkdir -p /app/config/clients
chmod -R a+rX /app/config 2>/dev/null || true

echo "[dind-entrypoint] Starting Ottergate and sandbox clients via inner Docker Compose..."
docker compose -p app -f /app/docker/docker-compose.inner.yml up -d --build

echo "[dind-entrypoint] System initialized successfully. Streaming inner logs:"
docker compose -p app -f /app/docker/docker-compose.inner.yml logs -f &

wait $DOCKERD_PID