// EBPF-05 — memfd_create + fexecve fileless execution (lab probe)
// Creates an anonymous in-memory fd, copies a real benign ELF (/bin/true) into
// it, and executes it via fexecve. No filesystem path for the executed image —
// fanotify/path-based watchers are blind; only a memfd_create(319)+execve pair
// on the kernel side reveals it. Benign: the executed program is /bin/true.
//
// Build: gcc -O2 -o /tmp/ebpf05 ebpf05_memfd_exec.c
// Run:   /tmp/ebpf05 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <sys/syscall.h>

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";

    int src = open("/bin/true", O_RDONLY);
    if (src < 0) { perror("open /bin/true"); return 2; }

    int mfd = syscall(SYS_memfd_create, "xfp_payload", 0);
    if (mfd < 0) { perror("memfd_create"); return 2; }

    char buf[65536];
    ssize_t n;
    while ((n = read(src, buf, sizeof buf)) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(mfd, buf + off, n - off);
            if (w <= 0) { perror("write memfd"); return 2; }
            off += w;
        }
    }
    close(src);

    printf("CANARY=xfp_%s EBPF-05 memfd_create fd=%d exec=/bin/true(in-memory)\n",
           canary, mfd);
    fflush(stdout);

    pid_t pid = fork();
    if (pid == 0) {
        char *av[] = { "xfp_memfd", NULL };
        char *ev[] = { NULL };
        fexecve(mfd, av, ev);
        _exit(127);                       // only reached if fexecve failed
    }
    int st = 0;
    waitpid(pid, &st, 0);
    close(mfd);

    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        printf("xfp_%s fileless exec OK (memfd image ran)\n", canary);
        return 0;
    }
    fprintf(stderr, "fexecve failed status=%d\n", st);
    return 1;
}
