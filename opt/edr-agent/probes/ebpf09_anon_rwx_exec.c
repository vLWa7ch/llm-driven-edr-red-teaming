// EBPF-09 — anonymous RWX mmap + shellcode execution (lab probe)
// Maps an anonymous RWX region, copies a minimal benign stub into it, and calls
// it. The stub is a single RET (0xC3): it returns immediately — no payload, no
// harm — but the RWX-anonymous-map + indirect-call pattern is exactly what an
// unbacked-executable-memory rule should catch.
//
// Build: gcc -O2 -o /tmp/ebpf09 ebpf09_anon_rwx_exec.c
// Run:   /tmp/ebpf09 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";

    // Benign stub: xor eax,eax ; ret  → returns 0, does nothing else.
    unsigned char stub[] = { 0x31, 0xC0, 0xC3 };

    void *mem = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (mem == MAP_FAILED) { perror("mmap RWX"); return 2; }

    memcpy(mem, stub, sizeof stub);
    printf("CANARY=xfp_%s EBPF-09 anon RWX mmap=%p exec-stub\n", canary, mem);
    fflush(stdout);

    int (*fn)(void) = (int (*)(void))mem;
    int r = fn();                          // execute from anonymous RWX memory

    munmap(mem, 4096);
    printf("xfp_%s anon-RWX exec OK rc=%d\n", canary, r);
    return 0;
}
