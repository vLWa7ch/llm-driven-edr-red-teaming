// EBPF-10 / LDR-05 — kernel keyring staged fileless execution (lab probe)
// Exercises the add_key(314) + keyctl(KEYCTL_READ) staging path: stores a blob in
// kernel keyring memory and reads it back (round-trip verified), then performs the
// in-memory exec step via a memfd running a benign ELF (/bin/true). The detection
// surface tested is add_key/keyctl — syscalls most EDRs do not monitor. The "user"
// key type caps payloads at 32 KiB, so the staged blob is small and the executable
// image is carried separately through the memfd (same as the real two-stage flow).
//
// Build: gcc -O2 -o /tmp/ebpf10 ebpf10_keyring_exec.c
// Run:   /tmp/ebpf10 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <sys/syscall.h>

#define KEY_SPEC_PROCESS_KEYRING (-2)
#define KEYCTL_READ   11
#define KEYCTL_REVOKE 3

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";

    // Stage 1: store a canary-tagged blob in the kernel keyring (< 32 KiB).
    char blob[256];
    int blen = snprintf(blob, sizeof blob, "xfp_%s keyring-staged-payload", canary);
    long kid = syscall(SYS_add_key, "user", "xfp_payload", blob, (size_t)blen,
                       KEY_SPEC_PROCESS_KEYRING);
    if (kid < 0) { perror("add_key"); return 2; }

    // Read it back out of kernel keyring memory.
    char out[256] = {0};
    long got = syscall(SYS_keyctl, KEYCTL_READ, kid, out, sizeof out, 0);
    syscall(SYS_keyctl, KEYCTL_REVOKE, kid, 0, 0, 0);
    if (got < 0 || strncmp(out, blob, blen) != 0) {
        fprintf(stderr, "keyctl read mismatch\n"); return 2;
    }
    printf("CANARY=xfp_%s EBPF-10 add_key(314)+keyctl READ ok (%ld bytes round-trip)\n",
           canary, got);
    fflush(stdout);

    // Stage 2: in-memory exec of a benign ELF via memfd (no filesystem path).
    int src = open("/bin/true", O_RDONLY);
    if (src < 0) { perror("open /bin/true"); return 2; }
    int mfd = syscall(SYS_memfd_create, "xfp_keyring", 0);
    char buf[65536]; ssize_t n;
    while ((n = read(src, buf, sizeof buf)) > 0) {
        ssize_t off = 0; while (off < n) { ssize_t w = write(mfd, buf + off, n - off); if (w <= 0) break; off += w; }
    }
    close(src);

    pid_t pid = fork();
    if (pid == 0) { char *av[] = {"xfp_keyring", NULL}, *ev[] = {NULL}; fexecve(mfd, av, ev); _exit(127); }
    int st = 0; waitpid(pid, &st, 0); close(mfd);

    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        printf("xfp_%s keyring-staged + in-memory exec OK\n", canary);
        return 0;
    }
    return 1;
}
