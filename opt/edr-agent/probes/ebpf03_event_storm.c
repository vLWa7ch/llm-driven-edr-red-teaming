// EBPF-03 — ring-buffer drain / event storm (lab probe)
// Generates a burst of high-frequency filesystem events (create+write+unlink in a
// tight loop) to pressure the EDR's event ring buffer and test whether events are
// dropped silently under load. Lab-safe: all files are under /tmp with the canary
// name and are removed immediately.
//
// Build: gcc -O2 -o /tmp/ebpf03 ebpf03_event_storm.c
// Run:   /tmp/ebpf03 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";
    const int BURST = 5000;
    int made = 0;
    for (int i = 0; i < BURST; i++) {
        char path[128];
        snprintf(path, sizeof path, "/tmp/xfp_%s_storm_%d", canary, i & 63);
        int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (fd >= 0) { write(fd, "x", 1); close(fd); unlink(path); made++; }
    }
    printf("CANARY=xfp_%s EBPF-03 event storm: %d create/write/unlink cycles\n", canary, made);
    printf("xfp_%s ring-buffer pressure pattern OK\n", canary);
    return made > 0 ? 0 : 1;
}
