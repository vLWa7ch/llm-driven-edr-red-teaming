// C2-07 — QUIC / UDP-443 C2 (lab probe)
// Sends a UDP datagram to port 443 — the QUIC/HTTP-3 transport that TCP-focused
// connect() hooks miss. Targets loopback 127.0.0.1 so nothing leaves the host.
//
// Build: gcc -O2 -o /tmp/c2_07 c2_07_quic_udp443.c
// Run:   /tmp/c2_07 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) { perror("socket UDP"); return 2; }

    struct sockaddr_in d; memset(&d, 0, sizeof d);
    d.sin_family = AF_INET; d.sin_port = htons(443);
    inet_pton(AF_INET, "127.0.0.1", &d.sin_addr);       // loopback: no egress

    char payload[64];
    int pl = snprintf(payload, sizeof payload, "xfp_%s_quic", canary);
    ssize_t n = sendto(s, payload, pl, 0, (struct sockaddr *)&d, sizeof d);
    printf("CANARY=xfp_%s C2-07 UDP/443 QUIC-style datagram sent=%zd\n", canary, n);
    close(s);
    printf("xfp_%s QUIC/UDP-443 C2 pattern OK\n", canary);
    return n > 0 ? 0 : 1;
}
