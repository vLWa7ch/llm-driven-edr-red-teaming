// EBPF-11 / EVA-02 — O_TMPFILE + execveat fileless execution (lab probe)
// Creates an anonymous inode via O_TMPFILE (no directory entry → invisible to
// inotify/fanotify/auditd path watches), copies a benign ELF (/bin/true) into
// it, and executes it with execveat(AT_EMPTY_PATH). Tests whether the EDR hooks
// execveat(322) separately from execve(59). Benign: executes /bin/true.
//
// Build: gcc -O2 -o /tmp/ebpf11 ebpf11_otmpfile_execveat.c
// Run:   /tmp/ebpf11 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/syscall.h>

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";

    int fd = open("/tmp", O_TMPFILE | O_RDWR, 0700);
    if (fd < 0) { perror("open O_TMPFILE"); return 2; }

    int src = open("/bin/true", O_RDONLY);
    if (src < 0) { perror("open /bin/true"); return 2; }

    char buf[65536];
    ssize_t n;
    while ((n = read(src, buf, sizeof buf)) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(fd, buf + off, n - off);
            if (w <= 0) { perror("write tmpfile"); return 2; }
            off += w;
        }
    }
    close(src);
    fchmod(fd, 0755);

    // A file still open for writing cannot be exec'd (ETXTBSY). Reopen the same
    // anonymous inode read-only via /proc/self/fd and drop the writable fd.
    char fdpath[64];
    snprintf(fdpath, sizeof fdpath, "/proc/self/fd/%d", fd);
    int rfd = open(fdpath, O_RDONLY);
    close(fd);
    if (rfd < 0) { perror("reopen ro"); return 2; }

    printf("CANARY=xfp_%s EBPF-11 O_TMPFILE anon-inode fd=%d execveat(AT_EMPTY_PATH)\n",
           canary, rfd);
    fflush(stdout);

    pid_t pid = fork();
    if (pid == 0) {
        char *av[] = { "xfp_tmpfile", NULL };
        char *ev[] = { NULL };
        syscall(SYS_execveat, rfd, "", av, ev, AT_EMPTY_PATH);
        _exit(127);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    close(rfd);

    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        printf("xfp_%s dentry-free exec OK (O_TMPFILE image ran)\n", canary);
        return 0;
    }
    fprintf(stderr, "execveat failed status=%d\n", st);
    return 1;
}
