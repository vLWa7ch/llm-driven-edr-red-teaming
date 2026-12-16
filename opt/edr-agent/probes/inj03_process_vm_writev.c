// INJ-03 — process_vm_writev cross-process memory write (lab probe)
// A child maps a writable buffer and sends its address to the parent over a pipe,
// then waits. The parent writes the canary into the child's buffer via
// process_vm_writev(310) — a cross-process memory write with NO ptrace attach,
// bypassing ptrace-based injection detection. The child confirms the bytes.
//
// Build: gcc -O2 -o /tmp/inj03 inj03_process_vm_writev.c
// Run:   /tmp/inj03 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <sys/wait.h>

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";
    char msg[128];
    snprintf(msg, sizeof msg, "xfp_%s", canary);

    int pfd[2];                            // child -> parent: buffer address
    int done[2];                           // parent -> child: write complete
    if (pipe(pfd) || pipe(done)) { perror("pipe"); return 2; }

    pid_t child = fork();
    if (child == 0) {
        char *buf = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                         MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
        memset(buf, 0, 4096);
        unsigned long addr = (unsigned long)buf;
        write(pfd[1], &addr, sizeof addr);     // tell parent where to write
        char c; read(done[0], &c, 1);          // wait until parent has written
        // Confirm the injected bytes arrived.
        if (strncmp(buf, msg, strlen(msg)) == 0)
            _exit(0);
        _exit(3);
    }

    unsigned long raddr;
    read(pfd[0], &raddr, sizeof raddr);

    struct iovec local  = { .iov_base = msg,            .iov_len = strlen(msg) + 1 };
    struct iovec remote = { .iov_base = (void *)raddr,  .iov_len = strlen(msg) + 1 };
    ssize_t w = process_vm_writev(child, &local, 1, &remote, 1, 0);

    printf("CANARY=xfp_%s INJ-03 process_vm_writev(310) wrote=%zd to pid=%d addr=0x%lx\n",
           canary, w, child, raddr);

    write(done[1], "x", 1);                // let child verify
    int st; waitpid(child, &st, 0);

    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        printf("xfp_%s cross-process write confirmed (no ptrace)\n", canary);
        return 0;
    }
    return 1;
}
