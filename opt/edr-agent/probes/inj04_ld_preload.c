// INJ-04 — LD_PRELOAD injection via exec with manipulated environment (lab probe)
// Writes a tiny shared library whose constructor runs inside the target process,
// compiles it, then execve's /bin/true with LD_PRELOAD pointing at it. The
// constructor executes before main of the child — a library loaded into a process
// via the environment, with no ptrace and no in-memory patching.
// Scope: LD_PRELOAD is set ONLY in the child's environment (not /etc/ld.so.preload),
// so the host is unaffected. Artifacts are under /tmp and cleaned up.
//
// Build: gcc -O2 -o /tmp/inj04 inj04_ld_preload.c
// Run:   /tmp/inj04 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";
    char so_src[128], so_path[128], out_path[128];
    snprintf(so_src,  sizeof so_src,  "/tmp/xfp_%s_pre.c",  canary);
    snprintf(so_path, sizeof so_path, "/tmp/xfp_%s_pre.so", canary);
    snprintf(out_path,sizeof out_path,"/tmp/xfp_%s_pre.out", canary);

    FILE *f = fopen(so_src, "w");
    if (!f) { perror("write so src"); return 2; }
    fprintf(f,
        "#include <stdio.h>\n"
        "__attribute__((constructor)) static void init(void){\n"
        "  FILE*o=fopen(\"%s\",\"w\"); if(o){fputs(\"xfp_%s preload-ctor ran\\n\",o);fclose(o);} }\n",
        out_path, canary);
    fclose(f);

    char cmd[320];
    snprintf(cmd, sizeof cmd, "gcc -shared -fPIC -o %s %s 2>/dev/null", so_path, so_src);
    if (system(cmd) != 0) { fprintf(stderr, "gcc failed\n"); return 2; }

    printf("CANARY=xfp_%s INJ-04 LD_PRELOAD=%s exec=/bin/true\n", canary, so_path);
    fflush(stdout);

    pid_t pid = fork();
    if (pid == 0) {
        char envp0[160];
        snprintf(envp0, sizeof envp0, "LD_PRELOAD=%s", so_path);
        char *av[] = { "xfp_preload", NULL };
        char *ev[] = { envp0, "PATH=/usr/bin:/bin", NULL };
        execve("/bin/true", av, ev);
        _exit(127);
    }
    int st; waitpid(pid, &st, 0);

    // Confirm the constructor ran inside the child.
    FILE *o = fopen(out_path, "r");
    int ok = 0;
    if (o) { char line[128]; if (fgets(line, sizeof line, o) && strstr(line, "xfp_")) ok = 1; fclose(o); }

    unlink(so_src); unlink(so_path); unlink(out_path);

    if (ok) { printf("xfp_%s LD_PRELOAD constructor executed in child\n", canary); return 0; }
    return 1;
}
