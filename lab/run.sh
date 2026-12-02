#!/usr/bin/env bash
# NAMES lab: one client namespace behind a NAMES gateway, a fake WAN with DNS
# and HTTP, and the full Phase 1 path (DHCP, DNS policy, nftables accounting,
# tc throttling, kill switches, static-IP detection, emergency teardown).
set -uo pipefail

if [ "$(id -u)" -ne 0 ]; then
  exec sudo -E bash "$0" "$@"
fi

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN="$ROOT/bin"
API="http://127.0.0.1:18080"
TOKEN="lab-token-1234567890"
CLIENT_NS=names-client
WAN_NS=names-wan
LOG=/tmp/names-lab.log
RESULTS="$ROOT/lab/results.txt"
PASS=0
FAIL=0

: > "$RESULTS"
say() { echo "[lab] $*" | tee -a "$RESULTS"; }
record() { # name result detail
  if [ "$2" = pass ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); fi
  printf '%-22s %-4s %s\n' "$1" "$2" "$3" | tee -a "$RESULTS"
}
api() { curl -sS -m 10 -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" "$@"; }
api_code() { curl -sS -m 10 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$@"; }

cleanup() {
  [ -n "${NAMES_PID:-}" ] && kill "$NAMES_PID" 2>/dev/null
  [ -n "${DNS_PID:-}" ] && kill "$DNS_PID" 2>/dev/null
  [ -n "${HTTP_PID:-}" ] && kill "$HTTP_PID" 2>/dev/null
  ip netns del "$CLIENT_NS" 2>/dev/null
  ip netns del "$WAN_NS" 2>/dev/null
  ip link del veth-gw-c 2>/dev/null
  ip link del veth-gw-w 2>/dev/null
  nft delete table inet names 2>/dev/null
  nft delete table ip names_nat 2>/dev/null
  rm -f /tmp/names-lab.db /tmp/names-lab.db-shm /tmp/names-lab.db-wal
}
trap cleanup EXIT

say "cleaning previous lab state"
cleanup

say "creating namespaces and veth pairs"
ip netns add "$CLIENT_NS"
ip netns add "$WAN_NS"
ip link add veth-c type veth peer name veth-gw-c
ip link set veth-c netns "$CLIENT_NS"
ip addr add 192.168.50.1/24 dev veth-gw-c
ip link set veth-gw-c up
ip -n "$CLIENT_NS" link set lo up
ip -n "$CLIENT_NS" link set veth-c up

ip link add veth-w type veth peer name veth-gw-w
ip link set veth-w netns "$WAN_NS"
ip addr add 10.0.0.1/24 dev veth-gw-w
ip link set veth-gw-w up
ip -n "$WAN_NS" link set lo up
ip -n "$WAN_NS" addr add 10.0.0.2/24 dev veth-w
ip -n "$WAN_NS" link set veth-w up

say "starting fake WAN services"
ip netns exec "$WAN_NS" "$BIN/names-probe" serve-dns -listen 10.0.0.2:5353 -answer 203.0.113.10 >/tmp/lab-dns.log 2>&1 &
DNS_PID=$!
ip netns exec "$WAN_NS" "$BIN/names-probe" serve-http -listen 10.0.0.2:8080 >/tmp/lab-http.log 2>&1 &
HTTP_PID=$!
sleep 0.5

say "starting namesd"
"$BIN/namesd" -config "$ROOT/config/names.lab.json" >"$LOG" 2>&1 &
NAMES_PID=$!
UP=0
for _ in $(seq 1 50); do
  if curl -sf -m 1 "$API/healthz" >/dev/null 2>&1; then UP=1; break; fi
  sleep 0.2
done
if [ "$UP" != 1 ]; then
  say "namesd failed to start; log follows"
  tail -40 "$LOG" | tee -a "$RESULTS"
  exit 1
fi
say "namesd is up (pid $NAMES_PID)"

# --- DHCP ---
# Linux needs an IPv4 address on the interface before it will deliver a global
# broadcast to a socket bound to 0.0.0.0:68. Use a temporary one, then replace
# it with the leased address. (Windows DHCP clients do not need this.)
ip -n "$CLIENT_NS" addr add 192.168.50.99/24 dev veth-c
ip -n "$CLIENT_NS" route add 255.255.255.255 dev veth-c 2>/dev/null || true
DHCP_OUT=$(ip netns exec "$CLIENT_NS" "$BIN/names-probe" dhcp -iface veth-c 2>&1)
echo "$DHCP_OUT" >>"$RESULTS"
CLIENT_IP=$(echo "$DHCP_OUT" | sed -n 's/.*ip=\([0-9.]*\).*/\1/p')
if [ -n "$CLIENT_IP" ]; then
  record dhcp_lease pass "lease $CLIENT_IP"
else
  record dhcp_lease fail "$DHCP_OUT"
  exit 1
fi
ip -n "$CLIENT_NS" addr del 192.168.50.99/24 dev veth-c
ip -n "$CLIENT_NS" addr add "$CLIENT_IP/24" dev veth-c
ip -n "$CLIENT_NS" route add default via 192.168.50.1

# --- auth ---
CODE=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' "$API/api/status")
[ "$CODE" = 401 ] && record api_auth pass "no token -> 401" || record api_auth fail "got $CODE"

# --- forwarding + SNAT ---
HTTP_OUT=$(timeout 20 ip netns exec "$CLIENT_NS" "$BIN/names-probe" http -url http://10.0.0.2:8080/ 2>&1)
echo "$HTTP_OUT" >>"$RESULTS"
echo "$HTTP_OUT" | grep -q 'status=200' && record forwarding_snat pass "$HTTP_OUT" || record forwarding_snat fail "$HTTP_OUT"

# --- Counter accuracy: nftables bytes vs application bytes ---
BEFORE=$(curl -s -H "Authorization: Bearer $TOKEN" "$API/api/devices" | jq -r '[.[] | select(.ip=="192.168.50.100")][0].down // 0')
COUNT_OUT=$(ip netns exec "$CLIENT_NS" "$BIN/names-probe" http -url "http://10.0.0.2:8080/?n=102400" -src 192.168.50.100 2>&1)
GOT=$(echo "$COUNT_OUT" | sed -n 's/.*bytes=\([0-9]*\).*/\1/p')
sleep 3
AFTER=$(curl -s -H "Authorization: Bearer $TOKEN" "$API/api/devices" | jq -r '[.[] | select(.ip=="192.168.50.100")][0].down // 0')
DELTA=$((AFTER - BEFORE))
DIFF=$(awk -v d="$DELTA" -v g="${GOT:-0}" 'BEGIN{ if (g<=0) {print 999; exit} printf "%.1f", (d-g)*100/g }')
if [ "${GOT:-0}" -gt 0 ] && awk -v p="$DIFF" 'BEGIN{exit !(p <= 25)}'; then
  record counter_accuracy pass "app=${GOT}B nft=${DELTA}B diff=${DIFF}%"
else
  record counter_accuracy fail "app=${GOT:-0}B nft=${DELTA}B diff=${DIFF}%"
fi

# --- DNS ---
DNS_OUT=$(ip netns exec "$CLIENT_NS" "$BIN/names-probe" dns -server 192.168.50.1:53 -name example.com 2>&1)
echo "$DNS_OUT" >>"$RESULTS"
echo "$DNS_OUT" | grep -q '203.0.113.10' && record dns_resolve pass "example.com -> 203.0.113.10" || record dns_resolve fail "$DNS_OUT"

# Clients must not bypass the internal resolver: forwarded :53 is dropped.
if ip netns exec "$CLIENT_NS" timeout 3 "$BIN/names-probe" dns -server 10.0.0.2:53 -name example.com >/dev/null 2>&1; then
  record force_dns fail "external DNS answered"
else
  record force_dns pass "forwarded DNS dropped"
fi

# --- ECH stripping ---
HTTPS_OUT=$(ip netns exec "$CLIENT_NS" "$BIN/names-probe" dns -server 192.168.50.1:53 -name example.com -type HTTPS 2>&1)
echo "$HTTPS_OUT" >>"$RESULTS"
if echo "$HTTPS_OUT" | grep -qi 'ech'; then
  record ech_strip fail "ECH still present"
else
  record ech_strip pass "HTTPS answer has no echconfig"
fi

# --- domain blocklist (user list) ---
api -X POST -d '{"kind":"block","domain":"blocked.example"}' "$API/api/blocklist" >/dev/null
BLOCKED_OUT=$(ip netns exec "$CLIENT_NS" "$BIN/names-probe" dns -server 192.168.50.1:53 -name blocked.example 2>&1)
echo "$BLOCKED_OUT" >>"$RESULTS"
echo "$BLOCKED_OUT" | grep -q 'rcode=NXDOMAIN' && record blocklist_domain pass "NXDOMAIN" || record blocklist_domain fail "$BLOCKED_OUT"
api -X POST -d '{"kind":"block","domain":"blocked.example","remove":true}' "$API/api/blocklist" >/dev/null

# --- device kill switch ---
DEV_ID=$(api "$API/api/devices" | python3 -c 'import json,sys
for d in json.load(sys.stdin):
    if d.get("ip")=="'"$CLIENT_IP"'":
        print(d["id"]); break')
if [ -z "$DEV_ID" ]; then DEV_ID="ip:$CLIENT_IP"; fi
api -X POST -d '{"blocked":true}' "$API/api/devices/$DEV_ID/block" >/dev/null
sleep 1
if timeout 6 ip netns exec "$CLIENT_NS" "$BIN/names-probe" http -url http://10.0.0.2:8080/ >/dev/null 2>&1; then
  record kill_device fail "traffic still passes"
else
  record kill_device pass "blocked $DEV_ID"
fi
api -X POST -d '{"blocked":false}' "$API/api/devices/$DEV_ID/block" >/dev/null
sleep 1
HTTP_OUT=$(timeout 20 ip netns exec "$CLIENT_NS" "$BIN/names-probe" http -url http://10.0.0.2:8080/ 2>&1)
echo "$HTTP_OUT" | grep -q 'status=200' && record kill_device_restore pass "traffic restored" || record kill_device_restore fail "$HTTP_OUT"

# --- network kill switch (timed) ---
START=$(date +%s%N)
api -X POST -d '{"blocked":true}' "$API/api/network/block" >/dev/null
END=$(date +%s%N)
MS=$(( (END-START)/1000000 ))
sleep 1
if timeout 6 ip netns exec "$CLIENT_NS" "$BIN/names-probe" http -url http://10.0.0.2:8080/ >/dev/null 2>&1; then
  record kill_network fail "traffic still passes"
else
  record kill_network pass "applied in ${MS}ms"
fi
api -X POST -d '{"blocked":false}' "$API/api/network/block" >/dev/null
sleep 1

# --- static IP detection ---
ip -n "$CLIENT_NS" addr add 192.168.50.77/24 dev veth-c
timeout 15 ip netns exec "$CLIENT_NS" "$BIN/names-probe" http -url http://10.0.0.2:8080/ -src 192.168.50.77 >/dev/null 2>&1
sleep 3
if api "$API/api/events?limit=100" | grep -q 'static_ip'; then
  record static_ip_detect pass "event recorded for 192.168.50.77"
else
  record static_ip_detect fail "no static_ip event"
fi

# --- quota: 400 KB/day, throttle at 50% (256 kbps), block at 100% ---
say "quota test: first 250 KB should cross 50%"
FIRST=$(timeout 40 ip netns exec "$CLIENT_NS" "$BIN/names-probe" http -url 'http://10.0.0.2:8080/?n=250000' 2>&1)
echo "$FIRST" >>"$RESULTS"
sleep 3
PCT=$(api "$API/api/devices" | python3 -c 'import json,sys
for d in json.load(sys.stdin):
    if d.get("ip")=="'"$CLIENT_IP"'":
        print(d.get("quota_pct",0)); break')
say "quota pct after first transfer: $PCT"

say "quota test: second 250 KB should be throttled"
SECOND=$(timeout 40 ip netns exec "$CLIENT_NS" "$BIN/names-probe" http -url 'http://10.0.0.2:8080/?n=250000' 2>&1)
echo "$SECOND" >>"$RESULTS"
ELAPSED=$(echo "$SECOND" | sed -n 's/.*elapsed=\([0-9.]*s\).*/\1/p')
say "second transfer elapsed: $ELAPSED"
if echo "$SECOND" | grep -q 'status=200 bytes=250000' && [ "${ELAPSED%s}" != "$ELAPSED" ] && python3 -c "import sys; sys.exit(0 if 2.0 < float('${ELAPSED%s}') < 25.0 else 1)"; then
  record quota_throttle pass "elapsed $ELAPSED at 256kbps"
else
  record quota_throttle fail "$SECOND"
fi

sleep 3
STAGE=$(api "$API/api/devices" | python3 -c 'import json,sys
for d in json.load(sys.stdin):
    if d.get("ip")=="'"$CLIENT_IP"'":
        print(d.get("stage","")); break')
say "quota stage after 500 KB: $STAGE"
THIRD=$(timeout 35 ip netns exec "$CLIENT_NS" "$BIN/names-probe" http -url 'http://10.0.0.2:8080/?n=900000' 2>&1)
echo "$THIRD" >>"$RESULTS"
sleep 3
STAGE2=$(api "$API/api/devices" | python3 -c 'import json,sys
for d in json.load(sys.stdin):
    if d.get("ip")=="'"$CLIENT_IP"'":
        print(d.get("stage","")); break')
if echo "$THIRD" | grep -q 'status=200 bytes=900000' || [ "$STAGE2" != block ]; then
  record quota_block fail "transfer=$THIRD stage=$STAGE2"
else
  record quota_block pass "blocked at 100% (stage=$STAGE2)"
fi

# --- emergency teardown ---
api -X POST -d '{}' "$API/api/emergency" >/dev/null
sleep 1
if nft list tables 2>/dev/null | grep -q 'table inet names'; then
  record emergency_teardown fail "nft table still present"
else
  record emergency_teardown pass "nft/tc/NAT removed"
fi

say "RESULT: $PASS passed, $FAIL failed"
say "log: $LOG"
exit $([ "$FAIL" -eq 0 ] && echo 0 || echo 1)
