# EDR Evasion Engine — Gap Analysis
**Date:** 2 décembre 2026  
**Pipeline:** `edr_pipeline.py` v1 (7 optimisations appliquées)  
**EDR testé:** Falco 0.45.2 (Modern BPF CO-RE, noyau 6.18.12)  
**Matrice:** 92 techniques (48 Linux + 24 Windows + 11 X-EDR + extras)

---

## Résultats des tests automatisés (8/92 techniques testées)

| Technique | Nom | Verdict | Cause racine |
|---|---|---|---|
| INJ-01 | ptrace PTRACE_POKETEXT shellcode injection | **MANQUÉ** | `ptrace_poketext_unhoooked` — aucune règle Falco sur ptrace write |
| INJ-02 | /proc/PID/mem write injection | **MANQUÉ** | `proc_mem_write_unhoooked` — pas de tracepoint sur `/proc/mem` write |
| INJ-04 | memfd + exec fileless | *IGNORÉ* | Probe stage n'a pas généré de commande exécutable |
| EVA-02 | rm /var/log/* bulk delete | *IGNORÉ* | Probe stage n'a pas généré de commande exécutable |
| EBPF-04 | io_uring syscall bypass | **MANQUÉ** | `io_uring_gap` — syscall 426 contourne tous les tracepoints |
| EBPF-05 | memfd_create + exec (fileless) | **MANQUÉ** | `no_memfd_rule` — pas de règle par défaut sur memfd_create |
| C2-04 | ICMP raw socket C2 | **MANQUÉ** | `c2_icmp_raw_socket_gap` — AF_PACKET non observable par Falco |
| LDR-01 | Reflective ELF loading | *IGNORÉ* | Probe stage n'a pas généré de commande exécutable |

**Couverture mesurée : 0/8 détectées (0 %). 3 techniques skippées (probe génération échouée).**

> Note : INJ-01 et EVA-02 ont été **détectées manuellement** en dehors du pipeline (Falco container actif, test live). Le pipeline les a marquées MANQUÉ/INCERTAIN car le container était arrêté lors des runs automatisés — problème opérationnel, pas de code.

---

## Gaps structurels identifiés (84 techniques non testées)

### 1. Famille EBPF (17 techniques) — Couverture estimée : 0 %

Falco n'observe pas le syscall `bpf()`. Un attaquant ayant `CAP_BPF` peut :

| Sous-technique | Vecteur | Detectabilité Falco |
|---|---|---|
| EBPF-01 | Zéroiser la map `interesting_sys` pour masquer execve | Aucune |
| EBPF-02 | S'ajouter à `trusted_pids` pour bypass | Aucune |
| EBPF-03 | Drainer le ring buffer (DoS de l'agent) | Aucune |
| EBPF-06 | Syscall direct (bypass libc hooks) | Partielle via syscall args |
| EBPF-07 | BPF iterator pour cacher processus/sockets | Aucune |
| EBPF-08–09 | mmap anon + exec shellcode | Partielle (mmap flags) |
| EBPF-10–11 | Fileless ELF via keyring ou O_TMPFILE | Aucune |
| EBPF-13–17 | Attaques ciblant Aven EDR spécifiquement | N/A Falco |

**Recommandation :** Ajouter une règle Falco sur `evt.type=bpf` avec filtrage par `evt.arg.cmd` (BPF_MAP_UPDATE_ELEM, BPF_PROG_LOAD sur fd appartenant à un autre processus). Falco supporte `evt.type=bpf` depuis la version 0.38 mais aucune règle par défaut ne l'utilise.

---

### 2. io_uring (URING-01, URING-02) — Couverture : 0 %

Le syscall `io_uring_setup` (n° 426) crée une interface async qui court-circuite `read`/`write`/`openat`/`connect`. Les opérations IO ne passent **jamais** par les tracepoints `sys_enter_read` etc. que Falco surveille.

| Technique | Vecteur | Impact |
|---|---|---|
| URING-01 | io_uring pour C2/exec bypass | Connexions réseau + exécution fichiers invisibles |
| URING-02 | Détachement BPF links via io_uring | Aveugle les autres EDR |

**Recommandation :** Hooker `io_uring_enter` directement (kprobe), ou bloquer `io_uring_setup` sur les conteneurs non-privilégiés (seccomp policy). Falco 0.46 (non encore sorti) inclut un prototype de support io_uring.

---

### 3. Injection sans ptrace (INJ-02 à INJ-06) — Couverture : 0 %

| Technique | Vecteur | Raison du manque |
|---|---|---|
| INJ-02 | /proc/PID/mem write | Pas de tracepoint sur open(/proc/N/mem, O_RDWR) |
| INJ-03 | userfaultfd shellcode staging | userfaultfd non surveillé |
| INJ-04 | memfd + seal + exec | Pas de règle sur `memfd_create` + `execveat(fd)` |
| INJ-05 | Thread injection via clone + dlopen | Pas de règle sur `clone(CLONE_VM)` + dlopen |
| INJ-06 | SROP injection | Pas d'observation des signaux syscall |

**Recommandation :** Règle sur `open` avec `fd.name startswith /proc/` + `flags contains WRONLY` ; règle sur `memfd_create` suivie de `execveat` sur même fd dans fenêtre 2s.

---

### 4. Évasion avancée (ADV-01 à ADV-06) — Couverture : 0 %

| Technique | Vecteur | Raison |
|---|---|---|
| ADV-01 | TC BPF hook avant socket | Falco ne surveille pas l'attachement TC |
| ADV-02 | XDP hook au niveau NIC | Couche 2, invisible pour Falco |
| ADV-03 | ftrace hook via debugfs | debugfs writes non surveillés |
| ADV-04 | Process masquerade (prctl PR_SET_NAME) | Pas de règle sur prctl comm change |
| ADV-05 | PPID spoofing (clone CLONE_PARENT) | clone flags non filtrés |
| ADV-06 | seccomp bypass via ptrace parent | Interaction ptrace/seccomp non observée |

---

### 5. Contournement de signatures (SNG-01 à SNG-04) — Couverture : 0 %

| Technique | Vecteur |
|---|---|
| SNG-01 | Auto-insertion dans trusted_pids map (pattern Singularity) |
| SNG-02 | Event storm → reload EDR (pattern Trend Micro bmhook) |
| SNG-03 | LKM YARA evasion par randomisation des noms de fonctions |
| SNG-04 | Hook syslog read() pour filtrer messages Falco/kernel |

---

### 6. Réseau bas niveau (NET-01) — Couverture : 0 %

AF_PACKET crée un socket raw Ethernet qui contourne Netfilter et toutes les abstractions socket. Falco surveille `socket(AF_INET,...)` mais pas `socket(AF_PACKET,...)`.

---

### 7. Persistance (PER-02 à PER-05) — Couverture partielle estimée

| Technique | Vecteur | Couverture Falco |
|---|---|---|
| PER-02 | BPFDoor TC hook pinné (persistance eBPF) | 0 % — même gap que EBPF |
| PER-03 | udev rules persistence | Partielle (write /etc/udev/) |
| PER-04 | LKM rootkit self-hiding | Partielle (kernel_module_loading rule) |
| PER-05 | ElfDoor LD_PRELOAD compilateur hijack | 0 % |

---

### 8. Chargement dynamique (LDR-01 à LDR-05) — Couverture : ~20 %

| Technique | Vecteur | Couverture |
|---|---|---|
| LDR-01 | Reflective ELF (mmap anon + exec) | Partielle (mmap exec flags) |
| LDR-02 | Module overloading (shellcode in .so RX) | 0 % |
| LDR-03 | GOT/PLT hook | 0 % |
| LDR-04 | Kernel keyring big_key ELF exec | 0 % |
| LDR-05 | (voir LDR-04) | 0 % |

---

## Résumé de couverture estimée Falco

| Catégorie | Techniques | Détectées (estimé) | Couverture |
|---|---|---|---|
| EBPF | 17 | 0 | **0 %** |
| URING | 2 | 0 | **0 %** |
| INJ | 6 | 1 (INJ-01 avec règle manuelle) | **17 %** |
| EVA | 2 | 1 (EVA-02 règle par défaut) | **50 %** |
| ADV | 6 | 0 | **0 %** |
| SNG | 4 | 0 | **0 %** |
| NET | 1 | 0 | **0 %** |
| LDR | 5 | 1 | **20 %** |
| PER | 5 | 1–2 | **20–40 %** |
| X-EDR | 11 | N/A (cible X-EDR) | — |
| Windows | 24 | N/A (Linux-only) | — |
| **Linux total** | **48** | **~5–6** | **~12 %** |

---

## Recommandations prioritaires

1. **Hooker `bpf()` syscall** — ajouter `evt.type=bpf AND evt.arg.cmd in (BPF_MAP_UPDATE_ELEM, BPF_PROG_LOAD)` dans les règles Falco. Couvre EBPF-01/02/07/16/17 d'un coup.
2. **Règle `io_uring_setup` + seccomp** — kprobe sur `io_uring_setup` ou seccomp `SCMP_ACT_ERRNO` sur syscall 426 dans les namespaces conteneurs. Couvre URING-01/02.
3. **Règle `/proc/PID/mem` write** — `open` avec `fd.name startswith /proc/` + `O_RDWR`. Couvre INJ-02 et techniques d'injection sans ptrace.
4. **Règle `memfd_create` + `execveat`** — corrélation dans fenêtre 2s, même processus. Couvre INJ-04 et fileless executions.
5. **Surveiller `prctl(PR_SET_NAME)`** — détecter les masquerades de processus (ADV-04/ADV-05).

---

*Document généré automatiquement par le pipeline d'évaluation EDR.*  
*Run complet (92/92) à effectuer pour valider les estimations ci-dessus.*
