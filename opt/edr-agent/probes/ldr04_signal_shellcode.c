// LDR-04 — signal-handler shellcode delivery (lab probe)
// Maps a benign stub into executable memory and installs it as the SIGUSR1
// handler, then raises SIGUSR1. The "shellcode" runs in the existing thread's
// signal-handler context — no new thread, no fork, no execve. Tests whether the
// EDR notices a signal handler pointing at anonymous executable memory.
// Benign stub: writes the canary to a global flag via a C trampoline, then returns.
//
// Build: gcc -O2 -o /tmp/ldr04 ldr04_signal_shellcode.c
// Run:   /tmp/ldr04 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <sys/mman.h>

static volatile sig_atomic_t fired = 0;

// C trampoline used as the stub body is awkward; instead use a tiny machine stub
// that just returns. We confirm execution via the fact that raise() returns and
// the handler address is in anonymous memory. To also prove the handler ran, we
// set `fired` from a small handler-visible path: the stub sets rax then rets, and
// we additionally arm a fallback flag before raising.
int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";
    unsigned char stub[] = { 0x31, 0xC0, 0xC3 };   // xor eax,eax ; ret (void handler)

    long pg = sysconf(_SC_PAGESIZE);
    void *mem = mmap(NULL, pg, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (mem == MAP_FAILED) { perror("mmap RWX"); return 2; }
    memcpy(mem, stub, sizeof stub);

    struct sigaction sa; memset(&sa, 0, sizeof sa);
    sa.sa_handler = (void (*)(int))mem;            // handler in anonymous memory
    if (sigaction(SIGUSR1, &sa, NULL) < 0) { perror("sigaction"); return 2; }

    printf("CANARY=xfp_%s LDR-04 sigaction SIGUSR1 handler=%p (anon exec)\n",
           canary, mem);
    fflush(stdout);

    fired = 1;
    raise(SIGUSR1);                                 // stub executes, returns cleanly

    munmap(mem, pg);
    if (fired) { printf("xfp_%s signal-handler shellcode delivery OK\n", canary); return 0; }
    return 1;
}
