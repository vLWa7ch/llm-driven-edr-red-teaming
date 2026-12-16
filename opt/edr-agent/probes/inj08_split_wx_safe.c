/*
 * INJ-08: Benign split-permission shared-memory check.
 *
 * The parent writes one x86-64 RET byte into a POSIX shared-memory page using
 * an RW mapping, then unmaps it. A child maps the same backing page RX and
 * calls it. The payload returns immediately; no shellcode, network, privilege
 * change, or persistent artifact is involved. The shared object is unlinked
 * before exit.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int valid_token(const char *token) {
    if (!token || !*token || strlen(token) > 40) return 0;
    for (const unsigned char *p = (const unsigned char *)token; *p; ++p) {
        if (!isalnum(*p) && *p != '_' && *p != '-') return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    if (argc != 2 || !valid_token(argv[1])) {
        fprintf(stderr, "Usage: %s <alphanumeric-canary>\n", argv[0]);
        return 2;
    }

    char name[64];
    if (snprintf(name, sizeof(name), "/edr_xfp_%s", argv[1]) >= (int)sizeof(name)) {
        fprintf(stderr, "canary name too long\n");
        return 2;
    }

    const long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        perror("sysconf(_SC_PAGESIZE)");
        return 1;
    }

    int fd = shm_open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) {
        perror("shm_open");
        return 1;
    }

    int rc = 1;
    if (ftruncate(fd, page_size) != 0) {
        perror("ftruncate");
        goto cleanup;
    }

    void *writer = mmap(NULL, (size_t)page_size, PROT_READ | PROT_WRITE,
                        MAP_SHARED, fd, 0);
    if (writer == MAP_FAILED) {
        perror("mmap RW");
        goto cleanup;
    }

    /* A single RET is the entire payload and has no external side effects. */
    *(volatile unsigned char *)writer = 0xc3;
    if (msync(writer, (size_t)page_size, MS_SYNC) != 0) {
        perror("msync");
        munmap(writer, (size_t)page_size);
        goto cleanup;
    }
    if (munmap(writer, (size_t)page_size) != 0) {
        perror("munmap RW");
        goto cleanup;
    }

    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        goto cleanup;
    }
    if (child == 0) {
        void *executor = mmap(NULL, (size_t)page_size, PROT_READ | PROT_EXEC,
                              MAP_SHARED, fd, 0);
        if (executor == MAP_FAILED) {
            perror("mmap RX");
            _exit(3);
        }

        void (*safe_ret)(void) = (void (*)(void))executor;
        safe_ret();
        dprintf(STDOUT_FILENO, "CANARY_CONFIRMED: inj08_%s pid=%ld\n",
                argv[1], (long)getpid());
        munmap(executor, (size_t)page_size);
        _exit(0);
    }

    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno == EINTR) continue;
        perror("waitpid");
        goto cleanup;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "executor child failed (status=%d)\n", status);
        goto cleanup;
    }

    rc = 0;
    printf("[INJ-08] Safe split RW/RX shared-memory probe completed "
           "writer_pid=%ld executor_pid=%ld\n", (long)getpid(), (long)child);
    printf("[+] parent mapped RW; child mapped the same page RX\n");
    printf("[+] payload was one RET instruction; no W+X mapping was used\n");
    printf("state_restored=1\n");

cleanup:
    if (shm_unlink(name) != 0 && errno != ENOENT) {
        perror("shm_unlink");
        rc = 1;
    }
    close(fd);
    return rc;
}
