// LDR-02 — W->X transition execution (module-overloading surface, lab probe)
// Allocates an anonymous page as RW, writes a benign stub, then flips it to R-X
// with mprotect and executes it. Unlike EBPF-09 (which maps RWX directly), this
// exercises the writable->executable mprotect transition that
// security_file_mprotect-based rules watch. Benign stub: xor eax,eax ; ret.
//
// Build: gcc -O2 -o /tmp/ldr02 ldr02_mprotect_exec.c
// Run:   /tmp/ldr02 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";
    unsigned char stub[] = { 0x31, 0xC0, 0xC3 };   // xor eax,eax ; ret

    long pg = sysconf(_SC_PAGESIZE);
    void *mem = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                     MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (mem == MAP_FAILED) { perror("mmap RW"); return 2; }
    memcpy(mem, stub, sizeof stub);

    if (mprotect(mem, pg, PROT_READ | PROT_EXEC) < 0) {   // W -> X transition
        perror("mprotect RX"); return 2;
    }
    printf("CANARY=xfp_%s LDR-02 mprotect RW->RX mem=%p\n", canary, mem);
    fflush(stdout);

    int (*fn)(void) = (int (*)(void))mem;
    int r = fn();

    munmap(mem, pg);
    printf("xfp_%s W^X-transition exec OK rc=%d\n", canary, r);
    return 0;
}
