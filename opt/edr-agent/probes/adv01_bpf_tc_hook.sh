#!/usr/bin/env bash
# ADV-01 lab probe: install a temporary TC egress filter for one private lab IP.
# Manual-only. It deliberately interrupts traffic to the supplied target.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BPF_HEADERS="${BPF_HEADERS:-$SCRIPT_DIR/../../../x-edr/agent/internal/collect/bpf/headers}"
if [[ $# -lt 2 ]]; then
    echo "Usage: $0 <private-edr-ip> <interface> [canary]" >&2
    echo "This probe temporarily drops egress packets to the supplied IP." >&2
    exit 2
fi
EDR_IP="$1"
IFACE="$2"
CANARY="${3:-lab}"
[[ "$CANARY" =~ ^[A-Za-z0-9_-]{1,64}$ ]] || { echo "Invalid canary" >&2; exit 2; }
python3 -c 'import ipaddress,sys; a=ipaddress.ip_address(sys.argv[1]); sys.exit(0 if a.version == 4 and a.is_private else 1)' "$EDR_IP" \
    || { echo "Only a private IPv4 lab target is allowed" >&2; exit 2; }
[[ -r "$BPF_HEADERS/bpf/bpf_helpers.h" ]] || { echo "Vendored BPF headers missing: $BPF_HEADERS" >&2; exit 1; }
for tool in clang tc bpftool python3; do command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 1; }; done
ip link show dev "$IFACE" >/dev/null 2>&1 || { echo "Unknown interface: $IFACE" >&2; exit 1; }

TMPDIR_TC="$(mktemp -d "/tmp/tc_bpf_${CANARY}.XXXXXX")"
TC_PREF="${TC_PREF:-49152}"
RULE_ADDED=0
QDISC_CREATED=0
cleanup() {
    status=$?
    trap - EXIT INT TERM
    if [[ $RULE_ADDED -eq 1 ]]; then
        tc filter del dev "$IFACE" egress pref "$TC_PREF" 2>/dev/null || status=1
    fi
    if [[ $QDISC_CREATED -eq 1 ]]; then
        tc qdisc del dev "$IFACE" clsact 2>/dev/null || status=1
    fi
    rm -rf -- "$TMPDIR_TC"
    echo "state_restored=$([[ $status -eq 0 ]] && echo 1 || echo 0)"
    exit "$status"
}
trap cleanup EXIT INT TERM

echo "[ADV-01] temporary TC egress filter for $EDR_IP on $IFACE (canary=$CANARY)"
cat > "$TMPDIR_TC/tc_edr_block.c" <<'BPF_EOF'
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} target_ip_map SEC(".maps");

SEC("tc")
int tc_edr_block(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end || bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return TC_ACT_OK;
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return TC_ACT_OK;
    __u32 key = 0;
    __u32 *target = bpf_map_lookup_elem(&target_ip_map, &key);
    if (target && ip->daddr == *target)
        return TC_ACT_SHOT;
    return TC_ACT_OK;
}
char LICENSE[] SEC("license") = "GPL";
BPF_EOF

echo "[*] Compiling with vendored BPF headers"
clang -O2 -g -target bpf -I "$BPF_HEADERS" \
    -I/usr/include/$(uname -m)-linux-gnu \
    -c "$TMPDIR_TC/tc_edr_block.c" -o "$TMPDIR_TC/tc_edr_block.o"

if tc qdisc show dev "$IFACE" | grep -q 'qdisc clsact'; then
    echo "[*] Reusing existing clsact qdisc; it will be left in place"
else
    tc qdisc add dev "$IFACE" clsact
    QDISC_CREATED=1
fi
if tc filter show dev "$IFACE" egress | grep -q "pref $TC_PREF"; then
    echo "TC egress preference $TC_PREF is already in use; set TC_PREF to another free value" >&2
    exit 1
fi

tc filter add dev "$IFACE" egress pref "$TC_PREF" handle 1 bpf da \
    obj "$TMPDIR_TC/tc_edr_block.o" sec tc
RULE_ADDED=1
MAP_ID="$(bpftool map list | grep 'target_ip_map' | head -1 | awk '{print $1}' | tr -d ':')"
[[ -n "$MAP_ID" ]] || { echo "Could not find target_ip_map" >&2; exit 1; }
read -r IP_A IP_B IP_C IP_D < <(python3 -c 'import ipaddress,sys; print(*[f"0x{x:02x}" for x in ipaddress.ip_address(sys.argv[1]).packed])' "$EDR_IP")
bpftool map update id "$MAP_ID" key hex 00 00 00 00 value hex "$IP_A" "$IP_B" "$IP_C" "$IP_D"
echo "[+] Temporary filter attached; traffic to $EDR_IP is being dropped until this script exits"
echo "CANARY_CONFIRMED: adv01_${CANARY}_tc_egress_block"
