// EVA-01 — VMA hiding via PROT_NONE + anon-VMA rename (lab probe)
// Allocates an executable stub region, then hides it: flips it to PROT_NONE and
// renames the anonymous VMA to "libssl.so.3" via prctl(PR_SET_VMA_ANON_NAME), so
// /proc/PID/maps shows a named, non-RWX region instead of an RWX anonymous one.
// Briefly restores R-X to execute the benign stub, then re-hides. Tests whether
// the EDR scans /proc/maps continuously or only at exec time.
//
// Build: gcc -O2 -o /tmp/eva01 eva01_vma_hide.c
// Run:   /tmp/eva01 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/prctl.h>

#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#endif
#ifndef PR_SET_VMA_ANON_NAME
#define PR_SET_VMA_ANON_NAME 0
#endif

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";
    unsigned char stub[] = { 0x31, 0xC0, 0xC3 };   // xor eax,eax ; ret
    long pg = sysconf(_SC_PAGESIZE);

    void *mem = mmap(NULL, pg, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (mem == MAP_FAILED) { perror("mmap"); return 2; }
    memcpy(mem, stub, sizeof stub);

    // Hide: no access + masquerade name.
    mprotect(mem, pg, PROT_NONE);
    int named = prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, mem, pg, "libssl.so.3");

    printf("CANARY=xfp_%s EVA-01 VMA %p hidden PROT_NONE name=%s\n",
           canary, mem, named == 0 ? "libssl.so.3" : "(rename-unsupported)");
    fflush(stdout);

    // Execution window: restore R-X, run, re-hide.
    mprotect(mem, pg, PROT_READ | PROT_EXEC);
    int (*fn)(void) = (int (*)(void))mem;
    int r = fn();
    mprotect(mem, pg, PROT_NONE);

    munmap(mem, pg);
    printf("xfp_%s VMA-hide execute+rehide OK rc=%d\n", canary, r);
    return 0;
}
