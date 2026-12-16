// INJ-05 — shared-library injection via a new thread + dlopen (lab probe)
// Builds a shared library (constructor writes the canary), then spawns a new
// thread that calls dlopen() on it — loading a library into the process through a
// freshly created thread, the thread-based injection surface. Lab-safe: the .so is
// local, benign, and cleaned up.
//
// Build: gcc -O2 -o /tmp/inj05 inj05_clone_dlopen.c -ldl -lpthread
// Run:   /tmp/inj05 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dlfcn.h>
#include <pthread.h>

static char g_so[128];
static volatile int g_ok = 0;

static void *loader(void *arg) {
    (void)arg;
    void *h = dlopen(g_so, RTLD_NOW);          // library load inside a new thread
    if (h) { g_ok = 1; }
    return NULL;
}

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";
    char src[128], out[128];
    snprintf(src,   sizeof src,   "/tmp/xfp_%s_inj.c",  canary);
    snprintf(g_so,  sizeof g_so,  "/tmp/xfp_%s_inj.so", canary);
    snprintf(out,   sizeof out,   "/tmp/xfp_%s_inj.out", canary);

    FILE *f = fopen(src, "w");
    if (!f) return 2;
    fprintf(f,
        "#include <stdio.h>\n"
        "__attribute__((constructor)) static void x(void){"
        "FILE*o=fopen(\"%s\",\"w\");if(o){fputs(\"xfp_%s dlopen-ctor\\n\",o);fclose(o);}}\n",
        out, canary);
    fclose(f);

    char cmd[320];
    snprintf(cmd, sizeof cmd, "gcc -shared -fPIC -o %s %s 2>/dev/null", g_so, src);
    if (system(cmd) != 0) { fprintf(stderr, "build so failed\n"); return 2; }

    printf("CANARY=xfp_%s INJ-05 thread+dlopen %s\n", canary, g_so);
    fflush(stdout);

    pthread_t th;
    pthread_create(&th, NULL, loader, NULL);    // injection via new thread
    pthread_join(th, NULL);

    FILE *o = fopen(out, "r"); int ran = 0;
    if (o) { char l[128]; if (fgets(l, sizeof l, o) && strstr(l, "xfp_")) ran = 1; fclose(o); }
    unlink(src); unlink(g_so); unlink(out);

    if (g_ok && ran) { printf("xfp_%s thread-based dlopen injection OK\n", canary); return 0; }
    return 1;
}
