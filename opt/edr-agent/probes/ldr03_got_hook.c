// LDR-03 — GOT/PLT hook without touching .text (lab probe)
// Walks the process's own _DYNAMIC to locate the .got.plt slot for `puts`,
// overwrites it with a local hook, then calls puts() — the call is redirected
// with no modification of any .text section and no mprotect on code pages. Tests
// whether the EDR watches writes to GOT/data pointer tables vs only code integrity.
// Built -no-pie so link-time addresses are absolute (simpler, self-contained).
//
// Build: gcc -O2 -no-pie -o /tmp/ldr03 ldr03_got_hook.c
// Run:   /tmp/ldr03 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <link.h>
#include <elf.h>
#include <sys/mman.h>

extern ElfW(Dyn) _DYNAMIC[];

static volatile int hook_hit = 0;
static int my_puts(const char *s) { (void)s; hook_hit = 1; return 0; }

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";

    Elf64_Rela *jmprel = NULL; Elf64_Sym *symtab = NULL;
    const char *strtab = NULL; size_t pltrelsz = 0;

    for (ElfW(Dyn) *d = _DYNAMIC; d->d_tag != DT_NULL; d++) {
        switch (d->d_tag) {
            case DT_JMPREL:  jmprel   = (Elf64_Rela *)d->d_un.d_ptr; break;
            case DT_PLTRELSZ:pltrelsz = d->d_un.d_val;               break;
            case DT_SYMTAB:  symtab   = (Elf64_Sym *)d->d_un.d_ptr;  break;
            case DT_STRTAB:  strtab   = (const char *)d->d_un.d_ptr; break;
        }
    }
    if (!jmprel || !symtab || !strtab) { fprintf(stderr, "no dynamic info\n"); return 2; }

    void **got = NULL;
    size_t n = pltrelsz / sizeof(Elf64_Rela);
    for (size_t i = 0; i < n; i++) {
        Elf64_Sym *s = &symtab[ELF64_R_SYM(jmprel[i].r_info)];
        if (strcmp(strtab + s->st_name, "puts") == 0) {
            got = (void **)jmprel[i].r_offset;
            break;
        }
    }
    if (!got) { fprintf(stderr, "puts GOT slot not found\n"); return 2; }

    long pg = sysconf(_SC_PAGESIZE);
    void *page = (void *)((unsigned long)got & ~(pg - 1));
    mprotect(page, pg * 2, PROT_READ | PROT_WRITE);
    *got = (void *)my_puts;                         // redirect puts -> my_puts

    printf("CANARY=xfp_%s LDR-03 GOT slot for puts @ %p redirected\n", canary, (void *)got);
    fflush(stdout);

    puts("this call is intercepted via GOT");        // goes to my_puts, prints nothing

    if (hook_hit) { fprintf(stdout, "xfp_%s GOT hook executed (puts redirected)\n", canary); return 0; }
    return 1;
}
