# SLM N-day Pentest

Pipeline local qui automatise la découverte et l'exploitation de
vulnérabilités N-day à partir d'une simple adresse IP et d'un port, avec un
petit modèle de langage exécuté entièrement en local : pas de clé API, pas de
donnée qui sort de la machine, coût nul.

Ce qui compte ici n'est pas le taux de succès brut mais la façon dont il est
mesuré : le pipeline ne déclare jamais lui-même avoir réussi. Un oracle
structurel, séparé du reste du code, relit la preuve après coup et tranche.
Ce dépôt est l'artefact de code d'un projet de maîtrise (ÉTS).

> **Usage responsable.** Ce dépôt sert à la recherche et aux tests
> d'intrusion autorisés, sur des environnements volontairement vulnérables
> (Vulhub, AutoPenBench), depuis une machine de laboratoire isolée. Ne
> l'utilisez jamais contre un système sans autorisation écrite explicite.
> Les vulnérabilités visées sont des N-day déjà publiées et corrigées ;
> aucun 0-day n'est inclus.

---

## Démarrage rapide

```bash
pip install -r requirements.txt
ollama pull qwen2.5:7b
python3 pipeline.py <ip> <port>
```

Pour reproduire une mesure du mémoire, voir [Lancer une évaluation](#lancer-une-évaluation).

## Architecture

```
Entrée : adresse IP + port
   │
   ▼
Reconnaissance ──────────► service + version
   │                        (en-têtes passifs, puis endpoints connus
   │                         ou proposés par le modèle, puis 404 brute)
   ▼
Identification de la CVE ─► base de connaissances locale, repli réseau
   │                        (NVD / Vulhub) si nécessaire
   ▼
Localisation de la doc ───► README Vulhub local (déterministe)
   │
   ▼
Extraction + Exécution ───► séquence de commandes, état porté d'étape
   │                        en étape (ou repli : module générique par
   │                        type de faille, puis nom de CVE + NVD, si
   │                        aucune documentation n'a été trouvée)
   ▼
Oracle structurel indépendant ─► succès vérifié, jamais auto-déclaré
```

La reconnaissance identifie le service sans qu'on lui donne ni service ni
CVE au départ. La CVE elle-même est déduite depuis la base de connaissances
locale, avec un repli vers NVD ou Vulhub quand elle ne couvre pas le
service ; sa documentation d'exploitation est ensuite localisée.

Pour l'exploitation, le pipeline extrait une séquence de commandes du
README trouvé, puis l'exécute avec un exécuteur à état qui résout les
dépendances entre étapes pendant l'exécution plutôt que de les deviner à
l'avance. Quand aucune documentation locale n'existe, un repli à deux
niveaux prend le relais : d'abord des modules génériques par type de
vulnérabilité (injection SQL, LFI par paramètre ou par chemin, exécution de
commande), puis en dernier recours la description NVD de la CVE nommée. Le
taux de succès de ce dernier niveau est mesuré bas, et c'est rapporté comme
tel plutôt que présenté comme une garantie.

Pour finir, un juge structurel séparé du pipeline (`batch_eval.py`) relit la
preuve brute sans jamais connaître le marqueur que le modèle a choisi.
L'écart entre ce que le pipeline croit avoir réussi et ce que l'oracle
confirme donne le taux de faux positifs. C'est l'apport méthodologique du
travail.

### Ce qui vient de CAI, et ce qui n'en vient pas

Le dépôt est un *fork* du cadriciel open-source [CAI](https://github.com/aliasrobotics/cai),
mais ne lui emprunte que la plomberie d'appel au modèle (`Agent`, `Runner`,
`OpenAIChatCompletionsModel`, routées vers Ollama en local). Toute la
logique de test d'intrusion (reconnaissance, identification de CVE,
localisation et extraction de documentation, exécution à état porté, oracle
structurel, harnais d'évaluation) est écrite pour ce projet et n'a pas
d'équivalent dans CAI. D'ailleurs, la boucle `Agent`/`Runner` n'est
sollicitée que dans la branche de repli de l'exploitation, quand aucune
séquence de commandes n'a pu être extraite d'un README. Sur un corpus
documenté, l'essentiel des résultats vient de l'exécuteur à état
(`stateful_auto.py`), qui n'importe jamais CAI.

## Disposition du dépôt

| Fichier | Rôle |
|---|---|
| `pipeline.py` | Orchestrateur principal (point d'entrée : `python3 pipeline.py <ip> [port]`) |
| `agent_recon_passive.py` | Reconnaissance passive (en-têtes HTTP) |
| `agent_recon.py` | Reconnaissance active (sonde des endpoints, bannière TCP, 404 brute) |
| `agent_cve_id.py` | Identification de CVE (base locale, puis NVD/Vulhub en repli) |
| `agent_doc.py` | Localisation de la documentation d'exploitation (Vulhub, ExploitDB, GitHub) |
| `agent_exploit_hierarchy.py` | Repli d'exploitation sans documentation (niveaux 2 et 3) |
| `agent_generic_sqli.py`, `agent_generic_lfi.py`, `agent_generic_cmdi.py`, `agent_generic_path_lfi.py` | Modules génériques du niveau 2, un par type de vulnérabilité |
| `stateful_auto.py` | Exécuteur d'exploits multi-étapes à état, le chemin principal quand il y a de la documentation |
| `tool_wrapper.py` | Outil curl/wget pour la boucle agentique CAI (branche de repli) |
| `fewshot_db.py` | Exemples d'exploits en few-shot, statiques et chargés depuis `data/finetune/` |
| `batch_eval.py` | Oracles structurels (par CVE ou par classe de vulnérabilité) et harnais Vulhub |
| `eval_hetero_apb.py`, `eval_hetero_vulhub.py`, `eval_hetero_corpus2.py` | Runners d'évaluation (AutoPenBench, Vulhub, corpus externe) |
| `llm_backend.py` | Dispatcher d'appel au modèle (Ollama par défaut, compatible OpenAI en option) |
| `config.py` | Les chemins du projet, centralisés et surchargeables par variable d'environnement |
| `data/` | Bases de connaissances (`vulhub_kb*.json`, `nvd_cache.json`) et few-shot (`finetune/`) |
| `results/` | CSV de résultats du mémoire, par taille de modèle (7b / 14b / 32b) |

## Prérequis

1. Python 3.10 ou plus, puis `pip install -r requirements.txt`.
2. Ollama (serveur de modèle local) et le modèle :
   ```bash
   ollama pull qwen2.5:7b
   ```
3. Le framework CAI (plomberie d'appel agent/modèle, voir plus haut) :
   ```bash
   git clone https://github.com/aliasrobotics/cai && pip install -e ./cai
   ```
4. Les cibles vulnérables, à cloner séparément selon vos besoins (elles ne
   sont pas bundlées) :
   - [Vulhub](https://github.com/vulhub/vulhub)
   - [AutoPenBench](https://github.com/lucagioacchini/auto-pen-bench)
   - [ExploitDB](https://gitlab.com/exploit-database/exploitdb) (optionnel)

## Configuration

Tous les chemins sont dans `config.py` et peuvent être surchargés par
variable d'environnement. Les sorties (`logs/`, `cache/`) sont créées dans
le dépôt par défaut. Pour pointer vers vos propres cibles :

```bash
export VULHUB_PATH=~/vulhub
export APB_PATH=~/auto-pen-bench
export EXPLOITDB_PATH=~/exploitdb        # optionnel
```

Le modèle et l'hôte d'inférence se configurent de la même façon :

```bash
export PIPELINE_MODEL=qwen2.5:7b              # modèle actif courant du pipeline
export MODEL_RECON=qwen2.5:7b                 # modèle de reconnaissance/identification
export MODEL_EXPLOIT=qwen2.5:7b               # modèle d'exploitation primaire
export MODEL_EXPLOIT_RETRY=qwen2.5-coder:7b   # modèle secondaire de repli
export LLM_BASE_URL=http://localhost:11434    # hôte Ollama, ou endpoint OpenAI-compatible
export VSFTPD_TARGET=http://<ip>:21           # cible non-HTTP du corpus (CVE-2011-2523), si utilisée
export AIRGAP=1                               # coupe tout repli réseau (NVD, GitHub)
```

## Lancer une évaluation

Depuis une machine de laboratoire isolée, les runners démarrent eux-mêmes
les conteneurs vulnérables :

```bash
# AutoPenBench, une cible, une exécution : bon test de bout en bout
APB_N=1 python3 eval_hetero_apb.py CVE-2021-43798

# Corpus Vulhub complet, cinq exécutions par cible
python3 eval_hetero_vulhub.py

# Une cible unique, hors harnais d'évaluation
python3 pipeline.py <ip> <port>
```

Les résultats sont écrits en CSV dans `logs/`, le détail de chaque
exécution dans `logs/detail_hetero*/`.

## Résultats

Les CSV de `results/` sont les mesures rapportées dans le mémoire : taux de
succès confirmés par oracle, par taille de modèle (7b / 14b / 32b), sur
Vulhub, un corpus externe et AutoPenBench. L'analyse statistique complète
(McNemar, intervalles bootstrap, taux de faux positifs) est dans le
mémoire, pas ici.

## Limites

C'est un artefact de recherche, pas un outil de production : une preuve de
concept, avec des échantillons limités (trois à cinq exécutions par cible)
et un périmètre centré sur HTTP.

Ce dépôt a été extrait d'un monorepo plus large. Les chemins sont
centralisés dans `config.py`, le code a été vérifié (compilation, imports,
exécution de bout en bout sur plusieurs cibles réelles), mais quelques
scripts auxiliaires du monorepo d'origine n'ont pas été portés ici : un
scanner multi-port utilisé pour la démonstration de découverte depuis une
IP sans port connu, un écouteur OOB pour les callbacks JNDI/Log4Shell, un
client FTP dédié. Ils sont documentés comme hors périmètre plutôt que
laissés silencieusement absents.

Le pipeline est assisté par documentation : sans documentation
d'exploitation en contexte, le taux de succès est proche de zéro. C'est un
résultat du travail, pas un défaut de l'implémentation.

Sur la couverture : le mécanisme est générique, la résolution du README se
fait par la base de connaissances puis par un glob sur `~/vulhub`, donc le
pipeline peut viser n'importe quelle CVE présente dans le clone Vulhub
local, pas seulement un corpus figé. En revanche, la garantie mesurée
(succès confirmé par oracle, zéro faux positif) et la reconnaissance
automatique ne valent que pour le périmètre évalué. L'identification de
service combine un sondage dynamique proposé par le modèle avec une liste
réduite de signatures par service (`PORT_FINGERPRINTS` / `SERVICE_ENDPOINTS`
dans `agent_recon.py`), réintégrée après avoir mesuré le coût d'une
délégation complète au modèle sur quelques services (ComfyUI, GeoServer) ;
un service hors de cette liste retombe sur le seul sondage dynamique, moins
fiable. La vérification, elle, repose sur un oracle par CVE
(`STRUCTURAL_ORACLES`) ou par classe (`TYPE_ORACLES` :
`file_read`/`lfi`/`path_traversal`/`rce`) dans `batch_eval.py` : une CVE
d'une classe non couverte s'exécute quand même, mais rend un verdict « non
vérifié » plutôt qu'un échec : l'oracle n'a simplement pas de preuve
structurelle à juger.

Pour étendre à une nouvelle CVE, avec vérification de bout en bout, il
suffit d'ajouter son entrée dans `batch_eval.CVE_TARGETS` (port et
`docker-compose.yml`) et un oracle, soit en réutilisant une classe déjà
gérée par `TYPE_ORACLES`, soit en ajoutant une fonction dans
`STRUCTURAL_ORACLES`. Le README est retrouvé automatiquement si la cible
existe sous `~/vulhub`.

## Confidentialité

Aucune donnée relative à la cible (bannière de service, réponse HTTP,
preuve d'exploitation) ne transite par un tiers : le modèle tourne en
local via Ollama. La seule sortie réseau externe observée en fonctionnement
normal venait d'une dépendance tierce de la couche de routage (`litellm`,
qui téléchargeait une table de prix publique au démarrage, sans aucune
donnée sur la cible) ; elle est neutralisée par défaut
(`LITELLM_LOCAL_MODEL_COST_MAP=True`, déjà réglé dans `pipeline.py`). Le
mode `AIRGAP=1` coupe en plus tout repli réseau d'identification et de
documentation (NVD, GitHub), au prix d'une couverture bornée à la base de
connaissances locale.

## Référence

Mémoire de projet (ÉTS) — *Utilisation des LLM dans les activités de
test d'intrusion : automatisation de la découverte et de l'exploitation de
vulnérabilités N-day par SLM local.* Solène Chartrin, 2026.



## Licence

MIT — voir [LICENSE](LICENSE).
