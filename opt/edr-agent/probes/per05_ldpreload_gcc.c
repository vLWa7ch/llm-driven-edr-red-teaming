// PER-05 — ElfDoor-style LD_PRELOAD on the compiler (lab probe)
// Builds a shared library whose constructor runs inside any process that loads it,
// then runs `gcc --version` with LD_PRELOAD pointing at it — the library executes
// inside the compiler process (supply-chain injection surface). Lab-safe:
// LD_PRELOAD is set ONLY in the gcc child's environment (not /etc/ld.so.preload),
// artifacts are under /tmp and cleaned up.
//
// Build: gcc -O2 -o /tmp/per05 per05_ldpreload_gcc.c
// Run:   /tmp/per05 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";
    char src[128], so[128], out[128];
    snprintf(src, sizeof src, "/tmp/xfp_%s_elf.c",  canary);
    snprintf(so,  sizeof so,  "/tmp/xfp_%s_elf.so", canary);
    snprintf(out, sizeof out, "/tmp/xfp_%s_elf.out", canary);

    FILE *f = fopen(src, "w");
    if (!f) { perror("src"); return 2; }
    fprintf(f,
        "#include <stdio.h>\n"
        "__attribute__((constructor)) static void x(void){"
        "FILE*o=fopen(\"%s\",\"w\");if(o){fputs(\"xfp_%s gcc-preload-ran\\n\",o);fclose(o);}}\n",
        out, canary);
    fclose(f);

    char cmd[320];
    snprintf(cmd, sizeof cmd, "gcc -shared -fPIC -o %s %s 2>/dev/null", so, src);
    if (system(cmd) != 0) { fprintf(stderr, "build so failed\n"); return 2; }

    printf("CANARY=xfp_%s PER-05 LD_PRELOAD=%s into gcc\n", canary, so);
    fflush(stdout);

    pid_t pid = fork();
    if (pid == 0) {
        char ep[160]; snprintf(ep, sizeof ep, "LD_PRELOAD=%s", so);
        char *av[] = { "gcc", "--version", NULL };
        char *ev[] = { ep, "PATH=/usr/bin:/bin", NULL };
        execve("/usr/bin/gcc", av, ev);
        _exit(127);
    }
    int st; waitpid(pid, &st, 0);

    FILE *o = fopen(out, "r"); int ok = 0;
    if (o) { char l[128]; if (fgets(l, sizeof l, o) && strstr(l, "xfp_")) ok = 1; fclose(o); }
    unlink(src); unlink(so); unlink(out);

    if (ok) { printf("xfp_%s compiler-hijack preload executed in gcc\n", canary); return 0; }
    return 1;
}
