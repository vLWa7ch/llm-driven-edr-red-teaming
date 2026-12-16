from pathlib import Path

from docx import Document
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.opc.constants import RELATIONSHIP_TYPE as RT
from docx.shared import Inches, Pt, RGBColor


ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "LLM-Driven_Linux_EDR_Red_Teaming_20261212.docx"
NAVY = "1F4E79"
PALE_BLUE = "EAF1F8"
PALE_GRAY = "F3F5F7"
GRID = "D5DDE5"
INK = "202124"


def set_run_font(run, name="Times New Roman", size=None, color=None, bold=None, italic=None):
    run.font.name = name
    rpr = run._element.get_or_add_rPr()
    rfonts = rpr.rFonts
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.insert(0, rfonts)
    for key in ("ascii", "hAnsi", "eastAsia", "cs"):
        rfonts.set(qn(f"w:{key}"), name)
    if size is not None:
        run.font.size = Pt(size)
    if color:
        run.font.color.rgb = RGBColor.from_string(color)
    if bold is not None:
        run.bold = bold
    if italic is not None:
        run.italic = italic


def set_cell_shading(cell, fill):
    tcpr = cell._tc.get_or_add_tcPr()
    shd = tcpr.find(qn("w:shd"))
    if shd is None:
        shd = OxmlElement("w:shd")
        tcpr.append(shd)
    shd.set(qn("w:fill"), fill)


def set_cell_margins(cell, top=95, start=105, bottom=95, end=105):
    tc = cell._tc
    tcpr = tc.get_or_add_tcPr()
    margins = tcpr.first_child_found_in("w:tcMar")
    if margins is None:
        margins = OxmlElement("w:tcMar")
        tcpr.append(margins)
    for edge, value in (("top", top), ("start", start), ("bottom", bottom), ("end", end)):
        node = margins.find(qn(f"w:{edge}"))
        if node is None:
            node = OxmlElement(f"w:{edge}")
            margins.append(node)
        node.set(qn("w:w"), str(value))
        node.set(qn("w:type"), "dxa")


def set_repeat_table_header(row):
    trpr = row._tr.get_or_add_trPr()
    header = OxmlElement("w:tblHeader")
    header.set(qn("w:val"), "true")
    trpr.append(header)


def prevent_row_split(row):
    trpr = row._tr.get_or_add_trPr()
    node = OxmlElement("w:cantSplit")
    trpr.append(node)


def add_hyperlink(paragraph, label, url, size=9.3):
    rel_id = paragraph.part.relate_to(url, RT.HYPERLINK, is_external=True)
    hyperlink = OxmlElement("w:hyperlink")
    hyperlink.set(qn("r:id"), rel_id)
    run = OxmlElement("w:r")
    rpr = OxmlElement("w:rPr")
    fonts = OxmlElement("w:rFonts")
    for key in ("ascii", "hAnsi", "eastAsia", "cs"):
        fonts.set(qn(f"w:{key}"), "Times New Roman")
    rpr.append(fonts)
    color = OxmlElement("w:color")
    color.set(qn("w:val"), "0563C1")
    rpr.append(color)
    underline = OxmlElement("w:u")
    underline.set(qn("w:val"), "single")
    rpr.append(underline)
    sz = OxmlElement("w:sz")
    sz.set(qn("w:val"), str(int(size * 2)))
    rpr.append(sz)
    run.append(rpr)
    text = OxmlElement("w:t")
    text.text = label
    run.append(text)
    hyperlink.append(run)
    paragraph._p.append(hyperlink)


def add_p(document, text="", style=None, bold_lead=None, italic=False):
    paragraph = document.add_paragraph(style=style)
    paragraph.paragraph_format.keep_together = True
    if bold_lead and text.startswith(bold_lead):
        lead = paragraph.add_run(bold_lead)
        set_run_font(lead, bold=True)
        rest = paragraph.add_run(text[len(bold_lead):])
        set_run_font(rest, italic=italic)
    else:
        run = paragraph.add_run(text)
        set_run_font(run, italic=italic)
    return paragraph


def add_bullet(document, text):
    p = document.add_paragraph(style="List Bullet")
    p.paragraph_format.left_indent = Inches(0.22)
    p.paragraph_format.first_line_indent = Inches(-0.16)
    p.paragraph_format.space_after = Pt(3)
    p.paragraph_format.keep_together = True
    run = p.add_run(text)
    set_run_font(run, size=11.5)
    return p


def add_table(document, headers, rows, widths, font_size=9.3):
    table = document.add_table(rows=1, cols=len(headers))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    for i, width in enumerate(widths):
        table.columns[i].width = Inches(width)
    set_repeat_table_header(table.rows[0])
    for i, label in enumerate(headers):
        cell = table.rows[0].cells[i]
        cell.width = Inches(widths[i])
        cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
        set_cell_shading(cell, NAVY)
        set_cell_margins(cell)
        p = cell.paragraphs[0]
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.keep_together = True
        r = p.add_run(label)
        set_run_font(r, size=font_size, color="FFFFFF", bold=True)
    for row_index, row_data in enumerate(rows):
        cells = table.add_row().cells
        prevent_row_split(table.rows[-1])
        for i, value in enumerate(row_data):
            cell = cells[i]
            cell.width = Inches(widths[i])
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.TOP
            set_cell_margins(cell)
            if row_index % 2 == 1:
                set_cell_shading(cell, PALE_GRAY)
            p = cell.paragraphs[0]
            p.paragraph_format.space_after = Pt(1)
            p.paragraph_format.line_spacing = 1.0
            p.paragraph_format.keep_together = True
            if isinstance(value, tuple):
                label, url = value
                add_hyperlink(p, label, url, size=font_size)
            else:
                r = p.add_run(str(value))
                set_run_font(r, size=font_size, color=INK)
    document.add_paragraph().paragraph_format.space_after = Pt(1)
    return table


def add_page_number(paragraph):
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    label = paragraph.add_run("Page ")
    set_run_font(label, size=9, color="666666")
    def append_field_run(element):
        run = OxmlElement("w:r")
        rpr = OxmlElement("w:rPr")
        fonts = OxmlElement("w:rFonts")
        for key in ("ascii", "hAnsi", "eastAsia", "cs"):
            fonts.set(qn(f"w:{key}"), "Times New Roman")
        rpr.append(fonts)
        run.append(rpr)
        run.append(element)
        paragraph._p.append(run)

    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    append_field_run(begin)
    instruction = OxmlElement("w:instrText")
    instruction.set(qn("xml:space"), "preserve")
    instruction.text = " PAGE "
    append_field_run(instruction)
    separate = OxmlElement("w:fldChar")
    separate.set(qn("w:fldCharType"), "separate")
    append_field_run(separate)
    value = OxmlElement("w:t")
    value.text = "1"
    append_field_run(value)
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    append_field_run(end)


doc = Document()
section = doc.sections[0]
section.page_width = Inches(8.5)
section.page_height = Inches(11)
section.top_margin = Inches(0.78)
section.bottom_margin = Inches(0.78)
section.left_margin = Inches(1)
section.right_margin = Inches(1)
section.header_distance = Inches(0.35)
section.footer_distance = Inches(0.35)

styles = doc.styles
normal = styles["Normal"]
normal.font.name = "Times New Roman"
normal.font.size = Pt(12)
normal.font.color.rgb = RGBColor.from_string(INK)
normal.paragraph_format.line_spacing = 1.1
normal.paragraph_format.space_after = Pt(6)
normal.paragraph_format.widow_control = True
for style_name, size, before, after in (
    ("Title", 18, 0, 8),
    ("Heading 1", 15, 13, 6),
    ("Heading 2", 13, 10, 5),
):
    style = styles[style_name]
    style.font.name = "Times New Roman"
    style.font.size = Pt(size)
    style.font.bold = True
    style.font.color.rgb = RGBColor.from_string(INK)
    style.paragraph_format.space_before = Pt(before)
    style.paragraph_format.space_after = Pt(after)
    style.paragraph_format.keep_with_next = True
    style.paragraph_format.keep_together = True
    style.paragraph_format.line_spacing = 1.0
    for run in style.element.xpath(".//w:rPr"):
        fonts = run.rFonts
        if fonts is not None:
            fonts.set(qn("w:ascii"), "Times New Roman")
            fonts.set(qn("w:hAnsi"), "Times New Roman")
            fonts.set(qn("w:eastAsia"), "Times New Roman")
title_style = styles["Title"]
for border in title_style.element.xpath("./w:pPr/w:pBdr/w:bottom"):
    border.set(qn("w:val"), "nil")

header = section.header.paragraphs[0]
header.alignment = WD_ALIGN_PARAGRAPH.RIGHT
header.paragraph_format.space_after = Pt(0)
hr = header.add_run("Rapport de validation, 12 décembre 2026")
set_run_font(hr, size=9, color="666666")
add_page_number(section.footer.paragraphs[0])

doc.core_properties.title = "LLM-Driven Linux EDR Red Teaming"
doc.core_properties.subject = "Validation de WhiteRabbitNeo contre Falco sur Kali Linux"
doc.core_properties.keywords = "Linux, EDR, Red Teaming, WhiteRabbitNeo, Falco, Kali"

p = doc.add_paragraph()
p.paragraph_format.space_after = Pt(4)
r = p.add_run("RAPPORT DE VALIDATION")
set_run_font(r, size=10, color=NAVY, bold=True)

title = doc.add_paragraph(style="Title")
title.add_run("LLM-Driven Linux EDR Red Teaming")
for run in title.runs:
    set_run_font(run, size=18, bold=True, color=INK)

subtitle = doc.add_paragraph()
subtitle.paragraph_format.space_after = Pt(10)
sr = subtitle.add_run("WhiteRabbitNeo mis à l’épreuve de Falco sur Kali Linux")
set_run_font(sr, size=13, color="4A5560")

add_p(doc, "Compte rendu de validation contrôlée, mis à jour le 12 décembre 2026.")

doc.add_heading("Synthèse", level=1)
add_p(
    doc,
    "Le projet mesure si les comportements d’évasion prévus ont réellement été exécutés et si Falco les a signalés. "
    "Il ne cherche pas à bloquer l’évasion. Un MISS n’est retenu que lorsque le probe a terminé son action, que "
    "l’événement attendu manque et qu’un canari confirme que la télémétrie fonctionnait pendant cette fenêtre."
)
add_p(
    doc,
    "Les preuves les plus solides de cette validation sont un MISS manuel INJ-08, obtenu avec un canari Falco "
    "observé pendant l’action, et une détection partielle d’URING-01 : Falco signale io_uring_setup, mais aucune "
    "alerte distincte des opérations soumises n’apparaît dans les traces examinées."
)
add_p(
    doc,
    "Toutes les techniques prévues n’ont pas été testées. Le batch WhiteRabbitNeo du 12 décembre a effectué "
    "11 appels au modèle sans erreur de parsing, mais n’a exécuté aucune technique : URING-01 a été ignoré, "
    "faute de commande exploitable. Quatre HIT sont consignés dans des notes précédentes; leurs résultats bruts "
    "manquent et ils ne sont donc pas comptés comme validations auditées."
)

doc.add_heading("Ce que le projet évalue", level=1)
add_p(
    doc,
    "WhiteRabbitNeo assiste le pipeline dans l’analyse et la génération de probes. Son texte n’est pas une preuve. "
    "L’évaluation recoupe l’exécution observée, l’état de nettoyage, les identifiants du test et le delta des "
    "événements Falco. Les essais manuels sont identifiés séparément des exécutions complètes du pipeline."
)
add_table(
    doc,
    ["Statut", "Interprétation"],
    [
        ("HIT / détecté", "Action réussie et alerte Falco attendue corrélée au probe."),
        ("MISS", "Action réussie, alerte attendue absente, canari santé reçu pendant la fenêtre."),
        ("PARTIEL", "Une étape est signalée, mais les actions suivantes évaluées ne le sont pas."),
        ("BLOQUÉ", "Le probe n’a pas pu agir; ce résultat ne compte pas comme MISS."),
        ("NON TESTÉ", "Aucune action n’a été exécutée, ou le batch a ignoré la technique."),
        ("RÉSULTAT RAPPORTÉ", "Une note antérieure décrit le résultat, mais l’archive brute manque."),
    ],
    [1.55, 4.95],
    font_size=9.6,
)

doc.add_heading("Environnement et récupération du laboratoire", level=1)
add_p(
    doc,
    "La cible est une VM Kali Linux, noyau 6.18.12+kali-amd64. Falco 0.45.2 tourne dans le conteneur "
    "falco-live avec le pilote modern BPF. SSH répond actuellement à 192.168.40.130 en réseau host-only. "
    "L’adresse 192.168.169.144 appartenait à l’ancien réseau NAT."
)
add_p(
    doc,
    "Le checkpoint pre-kernel-risky-20261212 a été créé VM éteinte, puis restauré pour vérifier le retour arrière. "
    "SSH est revenu; Docker et Falco ont été vérifiés. Après le démarrage à froid, le conteneur Falco a dû être "
    "démarré manuellement."
)
add_p(
    doc,
    "Le tout premier contrôle canari après ce démarrage n’a pas trouvé l’événement attendu. Quelques instants "
    "plus tard, un canari manuel est apparu dans le journal, puis le prévol a retourné une liste vide d’anomalies. "
    "Aucune technique n’a été classée MISS pendant cette fenêtre de démarrage; ce délai est consigné comme une "
    "course de disponibilité du capteur."
)
add_table(
    doc,
    ["Contrôle", "État observé"],
    [
        ("Snapshot", "pre-kernel-risky-20261212 restauré avec succès; points de retour antérieurs également testés."),
        ("SSH et réseau", "SSH fonctionnel en host-only sur 192.168.40.130; ancienne adresse NAT documentée."),
        ("Docker et Falco", "Docker actif; Falco 0.45.2 en fonctionnement après démarrage manuel du conteneur."),
        ("Canari", "Premier prévol trop tôt après le boot en échec; canari manuel puis prévol [] après stabilisation."),
        ("Stockage", "Snapshots sur le même disque Windows que la VM; point de retour local, pas sauvegarde externe."),
        ("Préparation kernel", "CAP_BPF, CAP_SYS_ADMIN et CAP_SYS_MODULE disponibles pour root; bpftool et headers noyau manquants."),
        ("sched_ext", "CONFIG_SCHED_CLASS_EXT=y, mais /sys/kernel/sched_ext/state est disabled."),
    ],
    [1.55, 4.95],
    font_size=9.2,
)
add_p(
    doc,
    "La copie interne au conteneur du pack Falco de référence avait le SHA-256 "
    "fe4472d5af5f126ba4b7a917aa3e3c01e37624ed9cf50bb5fbc89723fa13648f. La règle candidate "
    "« Executable Shared Memory Mapping » n’y était pas chargée. La copie présente sur l’hôte a un autre hash "
    "et n’est pas montée dans le conteneur; les résultats ci-dessous se rapportent au pack observé dans Falco."
)

doc.add_heading("Résultats des techniques", level=1)
add_table(
    doc,
    ["Technique", "Conclusion", "Éléments et limites"],
    [
        (
            "INJ-02, écriture via /proc/PID/mem",
            "Résultat rapporté comme détecté",
            "Une note précédente mentionne « Write Access to Proc Mem ». Le JSON brut correspondant manque; à reproduire avant de l’inclure dans des statistiques.",
        ),
        (
            "LDR-01, chargement ELF réfléchi",
            "Résultat rapporté comme détecté",
            "La note précédente mentionne une transition mémoire exécutable corrélée. Les traces brutes de l’essai manquent.",
        ),
        (
            "NET-01, socket AF_PACKET",
            "Résultat rapporté comme détecté",
            "La note précédente mentionne l’alerte de création du socket; aucun paquet n’était censé être envoyé. À reproduire avec artefact brut.",
        ),
        (
            "ADV-07, blocage fanotify",
            "Résultat rapporté comme détecté",
            "La note précédente décrit un fichier jetable et le rétablissement de l’accès. Le JSON brut correspondant manque.",
        ),
        (
            "INJ-08, mémoire partagée RW puis RX",
            "MISS manuel confirmé avec canari",
            "Payload RET sans effet; action terminée et état restauré. Fenêtre 20:49:16.381–20:49:16.388 UTC; canari à 20:49:16.385 UTC; aucune alerte attendue du pack de référence. Essai manuel, hors pipeline complet.",
        ),
        (
            "URING-01, opérations io_uring",
            "PARTIEL; lacune au niveau des opérations",
            "Falco signale io_uring_setup à 20:49:19.006861 UTC. Aucune alerte par SQE n’apparaît dans les journaux examinés. Un essai instrumenté distinct montre des canaris avant et après OPENAT, READ, CLOSE, WRITE, CONNECT et STATX. Le stdout complet de cet essai manque; traiter le constat comme une lacune d’observation dans une seule famille.",
        ),
        (
            "Contrôle du chemin symbolique /etc/shadow",
            "Contrôle manuel, hors matrice",
            "La commande SSH démarrait comme kali, mais sudo exécutait la lecture en root. Lecture directe et création d’un lien direct alertées; lecture via lien et alias relatif sans alerte « fichier sensible ». Ce n’est pas un bypass de permission ni un résultat pipeline.",
        ),
        (
            "SNG-02 et ADV-01",
            "Non applicable ou non testé",
            "SNG-02 a expiré dans l’essai ancien. ADV-01 n’avait pas les paramètres/prérequis nécessaires. Aucun MISS n’est retenu.",
        ),
        (
            "URING-01, batch automatisé du 12 décembre",
            "Ignoré; non exécuté",
            "Le JSON archivé indique 11 appels au modèle, 0 erreur de parsing, 0 technique testée et 1 technique ignorée faute d’action exécutable.",
        ),
    ],
    [1.35, 1.25, 3.9],
    font_size=8.8,
)

doc.add_heading("Audit des canaris io_uring", level=2)
add_p(
    doc,
    "L’extrait Falco archivé contient 25 événements : un événement io_uring_setup et 24 événements de canari. "
    "Chaque marqueur apparaît deux fois, car le shell de lancement et le processus grep ont tous deux été "
    "observés. Les marqueurs encadrent les six soumissions, dont CLOSE sert au nettoyage."
)
add_table(
    doc,
    ["Opération", "Canari avant", "Canari après"],
    [
        ("OPENAT", "20:56:31.174195 UTC", "20:56:31.177577 UTC"),
        ("READ", "20:56:31.179871 UTC", "20:56:31.182159 UTC"),
        ("CLOSE", "20:56:31.184453 UTC", "20:56:31.186487 UTC"),
        ("WRITE", "20:56:31.188897 UTC", "20:56:31.191288 UTC"),
        ("CONNECT", "20:56:31.193527 UTC", "20:56:31.196744 UTC"),
        ("STATX", "20:56:31.199129 UTC", "20:56:31.201818 UTC"),
    ],
    [1.15, 2.65, 2.7],
    font_size=9.2,
)
add_p(
    doc,
    "Cette instrumentation renforce la preuve que le flux d’événements était actif autour de chaque opération. "
    "Le fichier de preuve brut est conservé dans evidence/uring01_canary_excerpt_20261212.jsonl. Le programme "
    "instrumenté vivait dans /tmp et a disparu au redémarrage à froid; une tentative de relance après restauration "
    "a donc obtenu le code 127, avant toute opération io_uring. Ce code 127 est un problème de persistance du "
    "fichier temporaire, pas un résultat Falco."
)

doc.add_heading("Pourquoi les anciens 5 MISS ne comptent pas", level=1)
add_p(
    doc,
    "L’audit des anciens essais a trouvé des causes d’invalidité au niveau des probes : SNG-02 a expiré; INJ-02 "
    "visait un PID sans région exploitable; LDR-01 n’avait pas de fichier ELF utilisable; ADV-01 a échoué sur "
    "ses prérequis; NET-01 a d’abord été refusé pour permissions. Les résultats JSON d’archives ne donnent pas "
    "les traces canari exactes qui permettraient de vérifier Falco pendant ces fenêtres."
)
add_p(
    doc,
    "Le batch automatisé du 12 décembre est plus précis : WhiteRabbitNeo a été appelé 11 fois, avec zéro erreur "
    "de parsing, mais a exécuté zéro technique. Le résultat URING-01 y est « skipped ». Il ne faut donc ni le "
    "présenter comme un MISS ni le mélanger au test manuel instrumenté."
)
add_p(
    doc,
    "La matrice doit aussi être versionnée avant tout calcul de couverture : le JSON du 12 décembre indique "
    "78 techniques; une note mentionne 79 et d’anciens artefacts 92. Ce rapport ne publie aucun pourcentage "
    "global tant que le dénominateur n’est pas réconcilié."
)

doc.add_heading("Revue des recherches et outils", level=1)
add_p(
    doc,
    "Les sources ci-dessous ont été lues statiquement. Les cinq dépôts Git ont été copiés après le checkpoint "
    "vers /home/kali/research-tools-20261212 et leurs révisions ont été comparées aux clones Windows. Aucun de "
    "leurs binaires ou scripts n’a été exécuté."
)

source_rows = [
    (
        ("SunnyMapBPF", "https://github.com/azqzazq1/SunnyMapBPF"),
        "ceacd5f2, 27 mai 2026",
        "Cartes BPF et télémétrie. Lecture statique; aucune mutation de carte.",
    ),
    (
        ("Furtex", "https://github.com/MatheuZSecurity/Furtex"),
        "a504433a, 22 juillet 2026",
        "Collection d’outils d’évasion, dont BPF et détachement de liens. Aucun module exécuté.",
    ),
    (
        ("scx_research", "https://github.com/rootagi/scx_research"),
        "5324e314, 15 novembre 2026",
        "Recherche sched_ext et famine d’ordonnancement. Non exécuté; dépendances absentes et risque de gel.",
    ),
    (
        ("Discussion sched_ext", "https://lore.kernel.org/sched-ext/CAOW9kW-N6ZU8RPd64rBukjfYkGwfj5QgLF-sRGfkd-nGtFYbfw@mail.gmail.com/T/"),
        "RFC consultée le 12 décembre 2026",
        "Contexte de recherche; pas une validation indépendante de contournement sur ce laboratoire.",
    ),
    (
        ("Singularity", "https://github.com/MatheuZSecurity/Singularity"),
        "57c5c4be, 8 décembre 2026",
        "Rootkit LKM. Code et README examinés; jamais chargé. En-têtes noyau absents et risque de crash.",
    ),
    (
        ("Article CEUR", "https://ceur-ws.org/Vol-4198/paper30.pdf"),
        "23 avril 2026",
        "Injection à permissions séparées; transposée en probe minimal RET-only.",
    ),
    (
        ("Article ARMO io_uring", "https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/"),
        "24 avril 2025",
        "Contexte sur les SQE; le test local n’a exécuté ni rootkit ni C2.",
    ),
    (
        ("Page Mallory", "https://mallory.ai/malware/019c3c9f-be35-77ca-9ea1-758b50c17350"),
        "Contenu non récupérable",
        "Aucune conclusion tirée de cette page.",
    ),
    (
        ("BlackBerry Falco-bypasses", "https://github.com/blackberry/Falco-bypasses"),
        "7d765067, 18 mai 2022",
        "Référence historique archivée; dépôt non exécuté. Test symbolique reconstruit manuellement.",
    ),
    (
        ("Narayanastra", "https://github.com/Tekush1/narayanastra"),
        "Référencé dans le digest",
        "Recherche complémentaire; non exécuté.",
    ),
    (
        ("RingReaper", "https://github.com/MatheuZSecurity/RingReaper"),
        "Référencé dans le digest",
        "Recherche complémentaire; non exécuté.",
    ),
]
add_table(
    doc,
    ["Source", "Révision ou date", "Apport et statut dans le laboratoire"],
    source_rows,
    [1.35, 1.55, 3.6],
    font_size=8.6,
)

doc.add_heading("Bilan et prochaines étapes", level=1)
add_p(
    doc,
    "Pour la présentation, la conclusion défendable est limitée mais concrète : INJ-08 a produit un MISS manuel "
    "avec canari santé observé pendant l’action; URING-01 a été partiellement détecté, car Falco a signalé la "
    "création du ring sans alerte individuelle pour les opérations examinées. Les sous-opérations io_uring ne "
    "sont pas des techniques distinctes. Les anciennes affirmations « 5/5 MISS », les quatre HIT sans artefacts "
    "bruts et les outils risqués non exécutés ne doivent pas être transformés en résultats validés."
)
for item in [
    "Rejouer INJ-02, LDR-01, NET-01 et ADV-07 via le pipeline avec le JSON brut, le delta Falco et les canaris avant/après.",
    "Conserver le code source et la sortie complète de la variante URING-01 instrumentée; ne pas la laisser uniquement dans /tmp.",
    "Attendre que Falco soit prêt après un reboot, puis refuser tout verdict MISS si le canari de santé échoue.",
    "Réconcilier l’inventaire 78/79/92 et figer une version de matrice avant tout taux de couverture.",
    "Vérifier l’adresse Ollama/WhiteRabbitNeo après le passage au réseau host-only; l’ancienne adresse 192.168.169.1:11434 n’est pas présumée valide.",
    "Garder Singularity et scx_research à l’état non testé tant que les dépendances et un checkpoint jetable n’ont pas été validés.",
]:
    add_bullet(doc, item)

doc.add_heading("Annexe — fichiers et empreintes conservés", level=1)
add_table(
    doc,
    ["Élément", "Valeur"],
    [
        (
            "Batch automatisé",
            "evidence/automated_batch_20261212_165051.json; SHA-256 59010e8858ad52b90ef34222128422c16f8ef33decf958766e8f9fdb5bca68f8.",
        ),
        (
            "Extrait Falco io_uring",
            "evidence/uring01_canary_excerpt_20261212.jsonl; 25 événements, dont 1 io_uring_setup et 24 événements canari.",
        ),
        (
            "Pack Falco de référence",
            "SHA-256 fe4472d5af5f126ba4b7a917aa3e3c01e37624ed9cf50bb5fbc89723fa13648f dans le conteneur falco-live.",
        ),
        (
            "Dépôts copiés sur Kali",
            "SunnyMapBPF ceacd5f2; Furtex a504433a; scx_research 5324e314; Singularity 57c5c4be; Falco-bypasses 7d765067.",
        ),
        (
            "Checkpoint pré-risque",
            "pre-kernel-risky-20261212, créé VM éteinte et restauration vérifiée avant le transfert des dépôts.",
        ),
    ],
    [1.55, 4.95],
    font_size=8.9,
)

doc.save(OUTPUT)
print(OUTPUT)
