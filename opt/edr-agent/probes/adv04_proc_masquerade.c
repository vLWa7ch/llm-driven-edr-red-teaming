// ADV-04 — process masquerade via prctl(PR_SET_NAME) + argv[0] overwrite (lab probe)
// Renames the running process to look like a kernel worker: sets /proc/self/comm
// via prctl(PR_SET_NAME) and overwrites argv[0] in place so ps/top show the fake
// name. The exec event (if the EDR captured comm at exec time) already recorded
// the real name — this only fools /proc polling. Benign: no other action.
//
// Build: gcc -O2 -o /tmp/adv04 adv04_proc_masquerade.c
// Run:   /tmp/adv04 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";
    const char *fake = "kworker/0:1H";

    prctl(PR_SET_NAME, fake, 0, 0, 0);              // /proc/self/comm

    // Overwrite argv[0] in place (bounded by its original length).
    if (argc > 0 && argv[0]) {
        size_t cap = strlen(argv[0]);
        strncpy(argv[0], fake, cap);
        argv[0][cap] = '\0';
    }

    char comm[32] = {0};
    FILE *f = fopen("/proc/self/comm", "r");
    if (f) { if (fgets(comm, sizeof comm, f)) comm[strcspn(comm, "\n")] = 0; fclose(f); }

    printf("CANARY=xfp_%s ADV-04 masquerade comm=%s argv0=%s\n", canary, comm, argv[0]);
    printf("xfp_%s process masquerade OK\n", canary);
    return 0;
}
