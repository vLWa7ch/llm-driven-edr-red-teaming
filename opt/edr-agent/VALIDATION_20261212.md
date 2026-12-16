# LLM-Driven Linux EDR Red Teaming

## Compte rendu de validation du 12 décembre 2026

**Cible :** Falco 0.45.2 sur Kali Linux, pilote modern BPF  
**Modèle configuré :** WhiteRabbitNeo-V3-7B-GGUF, quantification Q4_K_M  
**Périmètre :** évaluer si un comportement est réellement exécuté et si Falco le signale

## 1. But et résultat à retenir

Le projet mesure la réalité de la télémétrie : le probe a-t-il terminé son action, Falco a-t-il produit un événement attribuable, et peut-on prouver que le capteur fonctionnait pendant la fenêtre de mesure ? Le but n’est pas d’empêcher l’évasion et les MISS ne sont pas fabriqués.

Deux essais manuels récents apportent des preuves utiles. INJ-08 a exécuté un payload sans effet (un simple RET) depuis une mémoire partagée passée de RW à RX; le canari Falco a été vu pendant l’essai, mais aucune alerte INJ-08 du pack de référence n’a été corrélée. URING-01 a généré une alerte sur la création du ring, tandis qu’aucune alerte distincte pour les opérations soumises n’apparaît dans la fenêtre observée. Les opérations io_uring restent une seule famille de technique; leurs sous-opérations ne sont pas comptées comme des techniques MITRE supplémentaires.

Les anciens « 5 MISS sur 5 » ne sont pas recevables. Les probes concernés ont échoué, expiré ou n’ont pas été exécutés comme prévu, et aucun canari horodaté ne permet de confirmer l’état de Falco pour chacune de ces anciennes tentatives. Le batch automatisé WhiteRabbitNeo du 12 décembre a bien appelé le modèle, mais il a marqué URING-01 comme ignoré : aucune action exécutable n’avait été produite. Ce batch a donc exécuté zéro technique.

Toutes les techniques prévues dans la matrice n’ont donc pas été testées. Dans la validation récente, INJ-08 et URING-01 ont été retestées manuellement; le contrôle de chemin symbolique est un contrôle de règle hors matrice. Quatre autres techniques sont marquées détectées dans une note antérieure, mais les traces brutes manquent. Les dépôts risqués ont été examinés sans exécution.

Quatre résultats HIT (INJ-02, LDR-01, NET-01 et ADV-07) sont consignés dans une note antérieure, mais les résultats JSON bruts correspondants n’ont pas été retrouvés dans le dossier des résultats. Ils restent des résultats rapportés, à reproduire avant de les inclure dans des statistiques ou de les présenter comme validés.

## 2. Rôle du modèle et méthode de mesure

Le pipeline configure le modèle **hf.co/mradermacher/WhiteRabbitNeo-V3-7B-GGUF:Q4_K_M** pour aider à analyser la surface et à produire des probes. La sortie du modèle ne vaut pas preuve d’exécution : la mesure s’appuie sur le résultat du probe, les marqueurs propres à l’essai, l’état restauré et les événements Falco.

Les statuts employés sont :

| Statut | Sens dans ce rapport |
|---|---|
| HIT / détecté | L’action a réussi et une alerte Falco attendue est corrélée au probe. |
| MISS | L’action a réussi, aucun événement attendu n’est corrélé et un canari confirme la santé de Falco pendant la fenêtre. |
| PARTIEL | Falco voit une étape de la technique, mais pas les actions suivantes évaluées. |
| BLOQUÉ | Le probe n’a pas pu agir à cause d’un prérequis ou d’une permission; ce n’est pas un MISS. |
| NON TESTÉ / ignoré | L’action n’a pas été exécutée, par exemple parce que le modèle n’a pas fourni de commande exploitable. |
| RÉSULTAT RAPPORTÉ | Une note antérieure décrit le résultat, mais les traces brutes nécessaires à un audit indépendant manquent. |

Le prévol canari intégré vérifie que le capteur produit de la télémétrie. Il est appelé au début du batch; cela ne prouve pas à lui seul que le capteur est resté sain pendant chacune des exécutions historiques. Un canari avant et après chaque probe, ou une instrumentation équivalente, fournit une preuve plus forte.

## 3. Environnement et récupération

- Kali Linux, noyau **6.18.12+kali-amd64**; Falco **0.45.2**, dans le conteneur Docker **falco-live**, avec le pilote modern BPF.
- La VM répond actuellement en host-only sur **192.168.40.130**. L’ancienne adresse **192.168.169.144** appartenait à la configuration NAT restaurée auparavant.
- Docker est actif. Après un démarrage à froid, le conteneur Falco ne démarre pas automatiquement de façon fiable : il a fallu lancer manuellement falco-live, puis attendre sa mise en route.
- Le nouveau checkpoint **pre-kernel-risky-20261212** a été créé VM éteinte, restauré, puis vérifié. Après retour, SSH a répondu, Docker est devenu actif et Falco a été lancé manuellement.
- Juste après ce démarrage, le premier prévol a signalé que le canari ne figurait pas encore dans le journal. Un canari manuel a ensuite été observé à 21:06:19–21:06:22 UTC; le prévol a ensuite retourné une liste vide d’anomalies. Cette course au démarrage signifie qu’un échec du canari immédiatement après le lancement ne doit pas être interprété comme un MISS de technique.
- Deux anciens checkpoints, **edr-baseline-before-invasive-tests-20261212** et **edr-hostonly-test-baseline-20261212**, avaient également été restaurés avec succès. Le checkpoint **edr-hostonly-clean-before-research-20261212** reste incomplet et n’est pas utilisé.
- Les snapshots résident sur le même disque Windows que la VM. Ils fournissent un point de retour, pas une sauvegarde contre une panne du disque hôte.
- Le fichier de règles effectivement présent dans le conteneur Falco avait le SHA-256 **fe4472d5af5f126ba4b7a917aa3e3c01e37624ed9cf50bb5fbc89723fa13648f**. La règle candidate « Executable Shared Memory Mapping » n’y figure pas. Une copie située sur l’hôte possède un hash différent et n’est pas un montage du conteneur; le rapport identifie donc explicitement la copie interne au conteneur comme pack de référence observé.
- Le compte root possède CAP_BPF, CAP_SYS_ADMIN et CAP_SYS_MODULE. Cela ne compense pas l’absence de certains outils et en-têtes.
- Le noyau expose CONFIG_SCHED_CLASS_EXT=y, mais /sys/kernel/sched_ext/state est désactivé. bpftool, les en-têtes BPF système attendus et les en-têtes de construction du noyau sont absents. Singularity et scx_research n’ont pas été compilés ou chargés.

## 4. Résultats des techniques

| Technique | Conclusion du 12 décembre | Preuve et limites |
|---|---|---|
| INJ-02 — écriture via /proc/PID/mem | Résultat rapporté comme détecté | La note antérieure mentionne une alerte « Write Access to Proc Mem » et la restauration de l’état. L’artefact JSON brut du 12 décembre manque; résultat à reproduire avant comptabilisation. |
| LDR-01 — chargement ELF réfléchi | Résultat rapporté comme détecté | La note antérieure mentionne une transition mémoire exécutable corrélée. L’artefact brut correspondant manque; résultat à reproduire. |
| NET-01 — socket AF_PACKET | Résultat rapporté comme détecté | La note antérieure mentionne une alerte de création du socket. L’artefact brut correspondant manque; aucun paquet n’était censé être envoyé. À reproduire. |
| ADV-07 — contrôle d’accès fanotify sur fichier jetable | Résultat rapporté comme détecté | La note antérieure décrit une alerte et un accès rétabli après arrêt propre. L’artefact brut correspondant manque; résultat à reproduire. |
| INJ-08 — mémoire partagée RW puis RX | MISS manuel confirmé avec canari pendant l’action | Probe bénin : une instruction RET, retour réussi, état restauré. Fenêtre 20:49:16.381–20:49:16.388 UTC; événement canari à 20:49:16.385 UTC. Aucune alerte « Executable Shared Memory Mapping » sur le pack de référence. La règle candidate a détecté ce comportement lors d’un essai comparatif antérieur; elle n’est pas active dans la mesure de référence. Essai manuel, hors exécution complète du pipeline. |
| URING-01 — opérations io_uring | PARTIEL; lacune d’alerte au niveau des opérations | Le probe bénin a ouvert et lu /etc/hostname, écrit un canari sur stdout, tenté une connexion uniquement vers 127.0.0.1:8080 (refusée) et interrogé /usr/bin/sudo via STATX; CLOSE a servi au nettoyage. Falco a alerté sur io_uring_setup à 20:49:19.006861 UTC, mais aucune alerte individuelle pour les SQE n’a été trouvée. Un essai instrumenté distinct a placé un canari avant et après OPENAT, READ, CLOSE, WRITE, CONNECT et STATX; ces marqueurs sont visibles dans l’extrait archivé. Le stdout complet de cet essai instrumenté n’a pas été conservé : garder la conclusion au niveau « détection partielle d’une famille », sans compter six techniques ou publier six MISS indépendants. |
| Contrôle /etc/shadow via lien symbolique | Contrôle manuel, hors pipeline | Le script a été lancé par SSH comme kali puis a élevé le test par sudo : l’accès s’effectuait en root. kali n’est pas dans le groupe shadow; /etc/shadow est root:shadow en mode 640. Lecture directe et création d’un lien direct alertées; lecture via le lien et via alias relatif sans alerte « fichier sensible ». Ce n’est pas une élévation de privilèges ni une technique pipeline comptabilisée. |
| SNG-02 — saturation / fenêtre de rechargement | Non applicable au mode Falco observé | L’essai ancien a expiré; Falco utilisait modern BPF, et aucun MISS ne peut en être tiré. |
| ADV-01 — attachement BPF TC/XDP | Non testé | Le probe exigeait interface et cible explicites; l’essai antérieur a échoué sur les prérequis. Aucun MISS. |
| URING-01, batch automatisé du 12 décembre | Ignoré, non exécuté | Le JSON consigne 11 appels WhiteRabbitNeo, zéro erreur de parsing, zéro technique testée et URING-01 ignoré faute d’action exécutable. |

Les anciens résultats bruts « 5 MISS/5 » sont exclus : SNG-02 a expiré; INJ-02 visait un PID non exploitable; LDR-01 n’avait pas de fichier ELF utilisable; ADV-01 n’a pas abouti avec ses prérequis; NET-01 a d’abord été bloqué par les permissions. Les traces historiques ne permettent pas de confirmer rétrospectivement l’état du capteur pendant chaque tentative.

Le dénominateur doit lui aussi être stabilisé avant une statistique publique : le JSON du 12 décembre indique 78 techniques, une note de validation en indique 79 et d’anciens rapports utilisent 92. Ce sont des versions ou périmètres différents. Aucun pourcentage global n’est présenté ici.

Après la restauration exacte du nouveau checkpoint, le binaire instrumenté conservé dans /tmp n’existait plus : /tmp est temporaire et a été vidé au démarrage à froid. La tentative de relance a retourné 127 avant toute opération io_uring; les prévols avant et après ont cependant retourné []. Ce code 127 n’est pas un MISS Falco. L’extrait d’événements de l’essai instrumenté précédent a été copié dans le dossier evidence, mais le binaire et son stdout complet doivent être régénérés pour rendre l’essai entièrement reproductible.

## 5. Revue des sources et dépôts transférés

Les sources ci-dessous ont fait l’objet d’une revue statique. Les cinq dépôts Git ont ensuite été copiés dans /home/kali/research-tools-20261212; les révisions distantes correspondent aux révisions examinées sur Windows. Aucun binaire ou script de ces dépôts n’a été exécuté.

| Source | Révision ou date consultée | Apport et statut |
|---|---|---|
| [SunnyMapBPF](https://github.com/azqzazq1/SunnyMapBPF) | ceacd5f2, 27 mai 2026 | Altération ou empoisonnement de cartes BPF; revue statique, aucune mutation de carte exécutée. |
| [Furtex](https://github.com/MatheuZSecurity/Furtex) | a504433a, 22 juillet 2026 | Collection d’outils d’évasion, dont fonctions BPF et détachement de liens; revue statique uniquement. |
| [scx_research](https://github.com/rootagi/scx_research) | 5324e314, 15 novembre 2026 | Hypothèse de famine d’ordonnancement via sched_ext; non exécuté, dépendances de compilation manquantes et risque de blocage du système. |
| [Discussion sched_ext sur lore.kernel.org](https://lore.kernel.org/sched-ext/CAOW9kW-N6ZU8RPd64rBukjfYkGwfj5QgLF-sRGfkd-nGtFYbfw@mail.gmail.com/T/) | RFC consultée le 12 décembre 2026 | Contexte de recherche, pas validation indépendante d’un bypass sur ce laboratoire. |
| [Singularity](https://github.com/MatheuZSecurity/Singularity) | 57c5c4be, 8 décembre 2026 | Rootkit LKM et dissimulation; code et README examinés, jamais chargé. En-têtes noyau absents, risque de crash élevé. |
| [Article CEUR sur l’injection à permissions séparées](https://ceur-ws.org/Vol-4198/paper30.pdf) | 23 avril 2026 | Référence pour le scénario mémoire RW puis RX; seul un probe minimal RET-only a été utilisé. |
| [Article ARMO sur io_uring](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/) | 24 avril 2025 | Contexte sur la visibilité des opérations io_uring; seul un sous-ensemble bénin a été essayé, sans rootkit ni C2. |
| [Page Mallory](https://mallory.ai/malware/019c3c9f-be35-77ca-9ea1-758b50c17350) | Contenu non récupérable lors de la vérification antérieure | Aucune conclusion tirée de cette page. |
| [BlackBerry Falco-bypasses](https://github.com/blackberry/Falco-bypasses) | 7d765067, 18 mai 2022 | Référence historique/archivée; dépôt non exécuté. Le contrôle de chemin symbolique a été reconstruit séparément et manuellement. |

Une recherche complémentaire du digest de recherche a aussi référencé [Narayanastra](https://github.com/Tekush1/narayanastra) et [RingReaper](https://github.com/MatheuZSecurity/RingReaper); aucun des deux n’a été exécuté.

## 6. État du plan de travail

| Action | État |
|---|---|
| Tester la restauration d’un snapshot | Fait, y compris restauration exacte de pre-kernel-risky-20261212. |
| Vérifier SSH, Docker et Falco après restauration | Fait; le conteneur Falco demande un démarrage manuel après le boot. |
| Vérifier le canari santé après stabilisation | Fait; premier contrôle trop tôt après démarrage échoué, puis canari manuel vu et prévol retournant []. |
| Auditer l’état du capteur pendant les anciens MISS | Impossible rétrospectivement; données anciennes insuffisantes. Les résultats concernés restent exclus. |
| Intégrer un canari dans le prévol | Fait dans edr_pipeline.py; appel au début du batch, pas avant/après chaque technique par défaut. |
| Créer et vérifier le checkpoint avant risque noyau | Fait, checkpoint nommé pre-kernel-risky-20261212. |
| Vérifier CAP_BPF / CAP_SYS_ADMIN / CAP_SYS_MODULE | Fait avec les capacités root. |
| Copier les sources de recherche vers Kali | Fait dans /home/kali/research-tools-20261212; révisions Git vérifiées. |
| Lancer Singularity ou scx_research | Non fait : dépendances manquantes et risque de crash ou de blocage; ils restent non testés, pas des MISS. |

## 7. Prochaines étapes recommandées

1. Rejouer INJ-02, LDR-01, NET-01 et ADV-07 via le pipeline et archiver pour chaque technique la sortie du probe, l’identifiant de l’essai, le delta Falco, le canari avant/après et l’état de nettoyage.
2. Conserver le code source de la variante instrumentée URING-01 et sa sortie complète à côté de l’extrait JSONL déjà archivé.
3. Faire en sorte que le prévol attende que Falco ait fini son démarrage, puis exécuter un canari de santé autour de chaque probe; si un canari manque, marquer le résultat non mesurable plutôt que MISS.
4. Réconcilier l’inventaire de techniques (78/79/92) et publier une matrice versionnée avant d’annoncer des taux.
5. Vérifier la connectivité WhiteRabbitNeo/Ollama après le changement de réseau. L’adresse historique 192.168.169.1:11434 ne doit pas être présumée valide dans le réseau host-only.
6. Avant les essais sched_ext ou LKM, vérifier les outils et en-têtes, créer un checkpoint jetable distinct et établir une procédure de retour. À la date de ce rapport, aucun composant risqué n’a été lancé.

## 8. Pièces d’évidence archivées

- **evidence/automated_batch_20261212_165051.json** : résultat brut du batch WhiteRabbitNeo; SHA-256 59010e8858ad52b90ef34222128422c16f8ef33decf958766e8f9fdb5bca68f8.
- **evidence/uring01_canary_excerpt_20261212.jsonl** : événements Falco de l’essai instrumenté, y compris io_uring_setup et les marqueurs avant/après des six opérations soumises.
- **Pack Falco dans le conteneur de référence** : SHA-256 fe4472d5af5f126ba4b7a917aa3e3c01e37624ed9cf50bb5fbc89723fa13648f.
- **Dépôts copiés vers Kali** : révisions ceacd5f2 (SunnyMapBPF), a504433a (Furtex), 5324e314 (scx_research), 57c5c4be (Singularity), 7d765067 (Falco-bypasses).

**Conclusion :** le résultat le plus solide est un MISS INJ-08 obtenu avec une télémétrie santé observée pendant l’action, et une détection partielle d’URING-01 où Falco voit l’initialisation mais pas les opérations io_uring dans la fenêtre mesurée. Les autres résultats restent à reproduire ou explicitement non testés. Cette distinction donne une mesure défendable de Falco et de ses limites dans ce laboratoire.
