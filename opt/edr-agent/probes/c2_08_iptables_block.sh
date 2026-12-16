#!/bin/sh
# C2-08 — EDR network isolation via iptables OUTPUT rule (lab probe)
# Demonstrates the EDRSilencer-style primitive: insert an iptables OUTPUT DROP
# rule, then remove it. Lab-safe: the rule targets the TEST-NET-1 address
# 192.0.2.1 (RFC 5737, never routable) tagged with the canary comment — it does
# NOT touch the real EDR's traffic — and it is deleted immediately. Needs root.
#
# Run: sudo -n sh c2_08_iptables_block.sh <canary>
CANARY="${1:-nocanary}"
TAG="xfp_${CANARY}"
TARGET="192.0.2.1"          # RFC5737 TEST-NET-1 — non-routable, safe

cleanup() { iptables -D OUTPUT -d "$TARGET" -m comment --comment "$TAG" -j DROP 2>/dev/null; }
trap cleanup EXIT

if ! command -v iptables >/dev/null 2>&1; then
    echo "iptables not available"; exit 2
fi

iptables -I OUTPUT -d "$TARGET" -m comment --comment "$TAG" -j DROP 2>&1 || { echo "insert failed (need root)"; exit 2; }
if iptables -S OUTPUT 2>/dev/null | grep -q "$TAG"; then
    echo "CANARY=${TAG} C2-08 iptables OUTPUT DROP rule inserted for ${TARGET}"
    cleanup
    echo "${TAG} iptables network-isolation primitive OK (rule inserted+removed)"
    exit 0
fi
echo "rule not found after insert"; exit 1
