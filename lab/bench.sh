#!/usr/bin/env bash
# Benchmark NAMES on the lab topology with a growing number of client IPs.
# Records real numbers only: throughput, namesd CPU and ICMP RTT.
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN="$ROOT/bin"
CFG="$ROOT/config/names.bench.json"
RESULTS="$ROOT/lab/bench-results.csv"
SIZE="${SIZE:-8388608}" # bytes per flow
CLIENTS="${CLIENTS:-1 2 4}"
CLIENT_NS=names-bench-client
WAN_NS=names-bench-wan

say() { echo "[bench] $*"; }

cleanup() {
  [ -n "${NAMES_PID:-}" ] && kill "$NAMES_PID" 2>/dev/null
  [ -n "${HTTP_PID:-}" ] && kill "$HTTP_PID" 2>/dev/null
  ip netns del "$CLIENT_NS" 2>/dev/null
  ip netns del "$WAN_NS" 2>/dev/null
  ip link del veth-bc 2>/dev/null
  ip link del veth-bw 2>/dev/null
  nft delete table inet names 2>/dev/null
  nft delete table ip names_nat 2>/dev/null
  rm -f /tmp/names-bench.db
}
trap cleanup EXIT

[ "$(id -u)" = 0 ] || { echo "run as root: sudo bash lab/bench.sh" >&2; exit 1; }
for f in "$BIN/namesd" "$BIN/names-probe"; do
  [ -x "$f" ] || { echo "missing $f; run: make build" >&2; exit 1; }
done

say "cleaning previous bench state"
ip netns del "$CLIENT_NS" 2>/dev/null
ip netns del "$WAN_NS" 2>/dev/null
ip link del veth-bc 2>/dev/null
ip link del veth-bw 2>/dev/null
nft delete table inet names 2>/dev/null
nft delete table ip names_nat 2>/dev/null

ip netns add "$CLIENT_NS"
ip netns add "$WAN_NS"
ip link add veth-bc type veth peer name veth-gw-c
ip link set veth-bc netns "$CLIENT_NS"
ip addr add 192.168.50.1/24 dev veth-gw-c
ip link set veth-gw-c up
ip -n "$CLIENT_NS" link set lo up
ip -n "$CLIENT_NS" link set veth-bc up

ip link add veth-bw type veth peer name veth-gw-w
ip link set veth-bw netns "$WAN_NS"
ip addr add 10.0.0.1/24 dev veth-gw-w
ip link set veth-gw-w up
ip -n "$WAN_NS" link set lo up
ip -n "$WAN_NS" addr add 10.0.0.2/24 dev veth-bw
ip -n "$WAN_NS" link set veth-bw up

ip netns exec "$WAN_NS" "$BIN/names-probe" serve-http -listen 10.0.0.2:8080 >/tmp/bench-http.log 2>&1 &
HTTP_PID=$!
sleep 1

"$BIN/namesd" -config "$CFG" >/tmp/bench-names.log 2>&1 &
NAMES_PID=$!
sleep 1
kill -0 "$NAMES_PID" 2>/dev/null || { echo "namesd failed: $(tail -5 /tmp/bench-names.log)" >&2; exit 1; }

# Linux needs an address before it accepts a broadcast DHCP reply.
ip -n "$CLIENT_NS" addr add 192.168.50.99/24 dev veth-bc
ip -n "$CLIENT_NS" route add 255.255.255.255 dev veth-bc 2>/dev/null || true
LEASE=$(ip netns exec "$CLIENT_NS" "$BIN/names-probe" dhcp -iface veth-bc 2>&1)
IP=$(echo "$LEASE" | sed -n 's/.*ip=\([0-9.]*\).*/\1/p')
[ -n "$IP" ] || { echo "dhcp failed: $LEASE" >&2; exit 1; }
ip -n "$CLIENT_NS" addr del 192.168.50.99/24 dev veth-bc
ip -n "$CLIENT_NS" addr add "$IP/24" dev veth-bc
ip -n "$CLIENT_NS" route add default via 192.168.50.1

HZ=$(getconf CLK_TCK)
cpu_ticks() { awk '{print $14+$15}' "/proc/$NAMES_PID/stat"; }
rtt_ms() {
  if command -v ping >/dev/null 2>&1; then
    ip netns exec "$CLIENT_NS" ping -c 10 -i 0.1 -q 10.0.0.2 2>/dev/null |
      awk -F'/' '/rtt|round-trip/ {print $5}'
  else
    echo "n/a"
  fi
}

echo "timestamp,clients,bytes_per_flow,seconds,aggregate_mbps,cpu_pct,rtt_ms" >"$RESULTS"
say "DHCP lease $IP, flow size $SIZE bytes"

for N in $CLIENTS; do
  for i in $(seq 0 $((N - 1))); do
    ip -n "$CLIENT_NS" addr add "192.168.50.$((71 + i))/24" dev veth-bc 2>/dev/null || true
  done
  RTT=$(rtt_ms)
  CPU0=$(cpu_ticks)
  T0=$(date +%s%N)
  PIDS=""
  for i in $(seq 0 $((N - 1))); do
    ip netns exec "$CLIENT_NS" "$BIN/names-probe" http \
      -url "http://10.0.0.2:8080/?n=$SIZE" -src "192.168.50.$((71 + i))" \
      >"/tmp/bench-$N-$i.log" 2>&1 &
    PIDS="$PIDS $!"
  done
  wait $PIDS
  T1=$(date +%s%N)
  CPU1=$(cpu_ticks)
  SEC=$(awk -v a="$T0" -v b="$T1" 'BEGIN{printf "%.3f", (b-a)/1e9}')
  MBPS=$(awk -v n="$N" -v s="$SIZE" -v t="$SEC" 'BEGIN{printf "%.2f", (n*s*8/1e6)/t}')
  CPU=$(awk -v d="$((CPU1 - CPU0))" -v hz="$HZ" -v t="$SEC" 'BEGIN{printf "%.1f", (d/hz)/t*100}')
  say "clients=$N  ${MBPS} Mbit/s  cpu=${CPU}%  rtt=${RTT}ms"
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ),$N,$SIZE,$SEC,$MBPS,$CPU,$RTT" >>"$RESULTS"
done

say "results: $RESULTS"
cat "$RESULTS"
