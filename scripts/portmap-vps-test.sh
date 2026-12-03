#!/bin/bash
# One-shot script to build and smoke-test argus portmap on a fresh VPS.
# Run as root on a Vultr/DO/etc. Ubuntu 22.04+ instance.
#
# Usage:
#   curl -fsSL https://... | bash    (or scp and run)
#   SCAN_PORTS=443,8443 bash portmap-vps-test.sh
#
# What it does:
#   1. Installs Go 1.24
#   2. Clones the portmap-stage1 branch of Argus
#   3. Applies iptables RST suppression on ports 61000-61999
#   4. Runs argus portmap against a small test target (Cloudflare 1.1.1.0/24)
#   5. Prints open-port count and sample lines
#
# Results to watch:
#   - Non-zero open-port count at a sane hit rate (~5-20% for 443)
#   - No "operation not permitted" errors (needs root or CAP_NET_RAW)
#   - No crash / panic
set -euo pipefail

ARGUS_REPO="${ARGUS_REPO:-git@github.com:mr-rizwan-syed/Argus.git}"
ARGUS_BRANCH="${ARGUS_BRANCH:-portmap-stage1}"
SCAN_PORTS="${SCAN_PORTS:-443,8443,4443}"
TEST_CIDR="${TEST_CIDR:-1.1.1.0/24}"   # Cloudflare /24 — 254 hosts, quick feedback
RATE="${RATE:-50000}"                    # conservative for first run
TIMEOUT="${TIMEOUT:-10}"
OUTPUT=/root/portmap-results.jsonl

log() { echo "[portmap-test] $(date -u +%T) $*"; }

# ── 1. Kernel tuning ──────────────────────────────────────────────────────────
log "Kernel tuning..."
sysctl -w net.ipv4.ip_local_reserved_ports=22,8731 2>/dev/null || true
sysctl -w net.ipv4.ip_local_port_range="1024 65535"
sysctl -w net.ipv4.tcp_fin_timeout=10
sysctl -w net.ipv4.tcp_max_tw_buckets=200000
sysctl -w net.ipv4.tcp_tw_reuse=1
sysctl -w fs.file-max=2097152 || true

# ── 2. RST suppression — REQUIRED for stateless SYN scanner ──────────────────
# Without this the kernel RSTs every incoming SYN-ACK because it has no open
# connection for ports 61000-61999. The receiver goroutine still validates the
# SYN-cookie, but the kernel's RST races with the reply and can break the
# remote host's handshake. The iptables rule silently drops the RST before it
# leaves the NIC.
log "Installing iptables RST suppression on ports 61000-61999..."
iptables -C OUTPUT -p tcp --sport 61000:61999 --tcp-flags RST RST -j DROP 2>/dev/null \
  || iptables -A OUTPUT -p tcp --sport 61000:61999 --tcp-flags RST RST -j DROP
log "RST suppression active."

# ── 3. Install Go ─────────────────────────────────────────────────────────────
if ! command -v go &>/dev/null; then
  log "Downloading Go 1.24..."
  wget -q https://go.dev/dl/go1.24.0.linux-amd64.tar.gz -O /tmp/go.tar.gz
  tar -C /usr/local -xzf /tmp/go.tar.gz
  rm /tmp/go.tar.gz
  export PATH=$PATH:/usr/local/go/bin
  echo 'export PATH=$PATH:/usr/local/go/bin' >> /etc/profile
fi
export PATH=$PATH:/usr/local/go/bin
log "Go $(go version)"

# ── 4. Install git if missing ─────────────────────────────────────────────────
if ! command -v git &>/dev/null; then
  apt-get update -q && apt-get install -y -q git
fi

# ── 5. Clone & build ──────────────────────────────────────────────────────────
BUILD_DIR=/root/argus-portmap-test
if [[ -d "$BUILD_DIR" ]]; then
  log "Updating existing clone..."
  git -C "$BUILD_DIR" fetch origin "$ARGUS_BRANCH"
  git -C "$BUILD_DIR" checkout "$ARGUS_BRANCH"
  git -C "$BUILD_DIR" reset --hard "origin/$ARGUS_BRANCH"
else
  log "Cloning $ARGUS_REPO branch $ARGUS_BRANCH..."
  git clone --depth=1 --branch "$ARGUS_BRANCH" "$ARGUS_REPO" "$BUILD_DIR"
fi

log "Building argus binary..."
cd "$BUILD_DIR"
CGO_ENABLED=0 go build -buildvcs=false -o /usr/local/bin/argus ./cmd/argus/
log "Build OK: $(argus 2>&1 | head -1 || true)"

# ── 6. Prepare target file ────────────────────────────────────────────────────
TARGET_FILE=/tmp/portmap-test-targets.txt
echo "$TEST_CIDR" > "$TARGET_FILE"
log "Target: $TEST_CIDR  Ports: $SCAN_PORTS  Rate: $RATE pps"

# ── 7. Run portmap ────────────────────────────────────────────────────────────
log "Starting portmap scan..."
time argus portmap \
  -i "$TARGET_FILE" \
  -p "$SCAN_PORTS" \
  -o "$OUTPUT" \
  -rate "$RATE" \
  -timeout "$TIMEOUT"

# ── 8. Report ─────────────────────────────────────────────────────────────────
TOTAL=$(wc -l < "$OUTPUT" || echo 0)
log "Scan complete. Open ports found: $TOTAL"
if [[ "$TOTAL" -gt 0 ]]; then
  log "Sample results (first 10 lines):"
  head -10 "$OUTPUT"
else
  log "WARNING: 0 results. Check:"
  log "  - Are you running as root?"
  log "  - Is the iptables rule active? (iptables -L OUTPUT -n)"
  log "  - Is the network interface correct? (-iface flag)"
fi
log "Full results: $OUTPUT"
