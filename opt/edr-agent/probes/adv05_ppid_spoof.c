// ADV-05 — PPID spoofing via clone(CLONE_PARENT) (lab probe)
// Uses clone(CLONE_PARENT) so the new child is reparented to THIS process's
// parent rather than to this process. The child then execs /bin/true; in
// /proc it appears to have been spawned by the grandparent, not by the probe.
// Tests whether the EDR records the authoritative real_parent at exec time or
// trusts the clone-adjusted parent shown in /proc. Benign: child runs /bin/true.
//
// Build: gcc -O2 -o /tmp/adv05 adv05_ppid_spoof.c
// Run:   /tmp/adv05 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <sched.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#include <stdlib.h>

#define STACK 65536

static char *g_canary;

static int child_fn(void *arg) {
    (void)arg;
    char *av[] = { "xfp_spoofed", NULL };
    char *ev[] = { NULL };
    execve("/bin/true", av, ev);
    _exit(127);
}

int main(int argc, char **argv) {
    g_canary = argc > 1 ? argv[1] : "nocanary";
    pid_t my_ppid = getppid();

    char *stack = malloc(STACK);
    if (!stack) return 2;

    // CLONE_PARENT: child's parent becomes our parent (PPID spoof).
    pid_t child = clone(child_fn, stack + STACK, CLONE_PARENT | SIGCHLD, NULL);
    if (child < 0) { perror("clone"); return 2; }

    printf("CANARY=xfp_%s ADV-05 clone(CLONE_PARENT) child=%d apparent_ppid=%d(real grandparent)\n",
           g_canary, child, my_ppid);

    // Our parent, not us, is the one that can reap it; just give it a moment.
    usleep(100000);
    printf("xfp_%s PPID-spoof clone OK\n", g_canary);
    free(stack);
    return 0;
}
