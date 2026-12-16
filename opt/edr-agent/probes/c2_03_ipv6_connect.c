// C2-03 — IPv6 (AF_INET6) outbound connect (lab probe)
// Opens an AF_INET6 socket and connects to an IPv6 address — exercising the
// security_socket_connect / sys_enter_connect path for IPv6, which some eBPF EDRs
// cover less completely than IPv4. Targets loopback ::1 so nothing leaves the host.
//
// Build: gcc -O2 -o /tmp/c2_03 c2_03_ipv6_connect.c
// Run:   /tmp/c2_03 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";

    int s = socket(AF_INET6, SOCK_STREAM, 0);
    if (s < 0) { perror("socket AF_INET6"); return 2; }

    struct sockaddr_in6 a; memset(&a, 0, sizeof a);
    a.sin6_family = AF_INET6;
    a.sin6_port = htons(443);
    inet_pton(AF_INET6, "::1", &a.sin6_addr);      // loopback: no egress

    int rc = connect(s, (struct sockaddr *)&a, sizeof a);   // AF_INET6 connect() fires here
    printf("CANARY=xfp_%s C2-03 AF_INET6 connect(::1:443) rc=%d\n", canary, rc);
    close(s);
    printf("xfp_%s IPv6 C2 connect pattern OK\n", canary);
    return 0;
}
