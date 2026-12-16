/*
 * NET-01: AF_PACKET raw socket creation check.
 *
 * Opens and closes one AF_PACKET socket so Falco's socket syscall rule can be
 * measured. It deliberately sends no frames and touches no network interface.
 * Requires CAP_NET_RAW; the prebuilt runner uses noninteractive sudo.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "test";
    printf("[NET-01] Creating AF_PACKET raw socket (canary=%s)\n", canary);

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        fprintf(stderr, "socket(AF_PACKET): %s\n", strerror(errno));
        return 1;
    }

    printf("[+] AF_PACKET socket created; no packet was sent\n");
    close(fd);
    printf("CANARY_CONFIRMED: net01_%s_af_packet_socket\n", canary);
    printf("state_restored=1\n");
    return 0;
}
