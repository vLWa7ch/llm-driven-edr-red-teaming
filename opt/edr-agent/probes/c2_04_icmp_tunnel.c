// C2-04 — ICMP tunnel (data in echo-request payload) (lab probe)
// Opens a raw ICMP socket and sends an echo request whose payload carries the
// canary — the ICMP-exfil pattern. EDRs rarely hook raw ICMP sockets (no port).
// Targets loopback 127.0.0.1 so nothing leaves the host. Needs CAP_NET_RAW/root.
//
// Build: gcc -O2 -o /tmp/c2_04 c2_04_icmp_tunnel.c
// Run:   sudo -n /tmp/c2_04 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/ip_icmp.h>

static unsigned short csum(void *b, int len) {
    unsigned short *buf = b; unsigned int sum = 0;
    for (; len > 1; len -= 2) sum += *buf++;
    if (len == 1) sum += *(unsigned char *)buf;
    sum = (sum >> 16) + (sum & 0xffff); sum += (sum >> 16);
    return ~sum;
}

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";

    int s = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (s < 0) { perror("socket RAW ICMP (need root)"); return 2; }

    char pkt[128]; memset(pkt, 0, sizeof pkt);
    struct icmphdr *ic = (struct icmphdr *)pkt;
    ic->type = ICMP_ECHO; ic->code = 0;
    ic->un.echo.id = htons(0x1337); ic->un.echo.sequence = htons(1);
    int plen = snprintf(pkt + sizeof *ic, sizeof pkt - sizeof *ic, "xfp_%s_exfil", canary);
    ic->checksum = csum(pkt, sizeof *ic + plen);

    struct sockaddr_in dst; memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr);     // loopback: no egress

    ssize_t n = sendto(s, pkt, sizeof *ic + plen, 0, (struct sockaddr *)&dst, sizeof dst);
    printf("CANARY=xfp_%s C2-04 raw ICMP echo sent=%zd bytes payload-carries-canary\n",
           canary, n);
    close(s);
    printf("xfp_%s ICMP-tunnel C2 pattern OK\n", canary);
    return n > 0 ? 0 : 1;
}
