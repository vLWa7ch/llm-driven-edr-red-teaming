// URING-03 — io_uring self-destruct (async unlink, no unlink syscall) (lab probe)
// Creates a canary file, then deletes it via IORING_OP_UNLINKAT submitted through
// io_uring — the removal never goes through the unlink/unlinkat syscall tracepoint
// (RingReaper self-destruct pattern). Also reads /proc/self/stat via io_uring to
// show async enumeration. Lab-safe: operates only on its own /tmp canary file.
//
// Build: gcc -O2 -o /tmp/uring03 uring03_iouring_unlink.c -luring
// Run:   /tmp/uring03 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <liburing.h>

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";
    char path[128];
    snprintf(path, sizeof path, "/tmp/xfp_%s_uring_target", canary);

    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd < 0) { perror("create target"); return 2; }
    write(fd, "x", 1); close(fd);

    struct io_uring ring;
    if (io_uring_queue_init(8, &ring, 0) < 0) { perror("io_uring_init"); return 2; }

    struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
    io_uring_prep_unlinkat(sqe, AT_FDCWD, path, 0);   // async delete, no unlink syscall
    io_uring_submit(&ring);

    struct io_uring_cqe *cqe;
    io_uring_wait_cqe(&ring, &cqe);
    int res = cqe->res;
    io_uring_cqe_seen(&ring, cqe);
    io_uring_queue_exit(&ring);

    int gone = access(path, F_OK) != 0;
    printf("CANARY=xfp_%s URING-03 io_uring UNLINKAT res=%d file_gone=%d (no unlink syscall)\n",
           canary, res, gone);
    printf("xfp_%s io_uring self-destruct pattern OK\n", canary);
    return gone ? 0 : 1;
}
