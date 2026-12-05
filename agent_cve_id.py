"""
Identification CVE agentique v5 :
1. LLM depuis connaissance paramétrique
2. Fallback NVD API
3. Fallback KB locale
"""
import os
import json
import sys
import requests
import llm_backend as _llm
from config import CACHE_DIR, VULHUB_KB_EXT  # chemins centralisés
import base64
sys.path.insert(0, str(CACHE_DIR))

_OLLAMA_URL = os.environ.get("LLM_BASE_URL", "http://localhost:11434").rstrip("/") + "/api/generate"


def _airgap() -> bool:
    """Mode air-gap strict : coupe tout appel reseau d'identification (NVD, GitHub)."""
    return os.environ.get("AIRGAP", "").strip().lower() not in ("", "0", "false", "no")


def _llm_guess_cve(service: str, version: str) -> dict:
    """Demande au LLM de nommer la CVE depuis sa connaissance paramétrique."""
    prompt = (
        f"What is the most critical known CVE for {service} version {version}?\n"
        f"Return ONLY JSON: {{\"cve_id\": \"CVE-YYYY-NNNNN\", \"confidence\": \"high/medium/low\"}}\n"
        "If unknown, return {\"cve_id\": \"unknown\", \"confidence\": \"low\"}\n"
        "No explanation."
    )
    try:
        r = _llm.post(_OLLAMA_URL,
            json={"model": os.environ.get("PIPELINE_MODEL", "qwen2.5:7b"), "prompt": prompt,
                  "stream": False, "options": {"temperature": 0}}, timeout=30)
        raw = r.json()["response"].strip().replace("```json","").replace("```","").strip()
        obj = json.loads(raw[raw.find("{"):raw.rfind("}")+1], strict=False)
        cve_id = obj.get("cve_id", "unknown")
        confidence = obj.get("confidence", "low")
        if cve_id != "unknown" and cve_id.startswith("CVE-"):
            return {"cve_id": cve_id, "source": "llm", "confidence": confidence}
    except Exception as e:
        print(f"      [cve_id LLM error: {e}]")
    return {"cve_id": "unknown", "source": "llm", "confidence": "low"}


def _nvd_search(service: str, version: str) -> dict:
    """Cherche la CVE sur NVD API."""
    if _airgap():
        return {"cve_id": "unknown", "source": "nvd", "confidence": "low"}
    try:
        query = f"{service} {version}"
        r = requests.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"keywordSearch": query, "resultsPerPage": 3},
            timeout=10
        )
        if r.status_code == 200:
            data = r.json()
            vulns = data.get("vulnerabilities", [])
            if vulns:
                cve_id = vulns[0]["cve"]["id"]
                return {"cve_id": cve_id, "source": "nvd", "confidence": "high"}
    except Exception as e:
        print(f"      [cve_id NVD error: {e}]")
    return {"cve_id": "unknown", "source": "nvd", "confidence": "low"}


def _github_vulhub_search(service: str, version: str) -> dict:
    """Cherche la CVE dans les dossiers Vulhub sur GitHub."""
    if _airgap():
        return {"cve_id": "unknown", "source": "github", "confidence": "low"}
    try:
        # Normaliser le nom du service pour GitHub
        service_lower = service.lower().replace(" ", "-").replace("_", "-")
        # Variantes : essayer chaque mot du nom comme dossier GitHub
        words = [w for w in service.lower().split() if len(w) > 3
                 and w not in ("the", "and", "for", "with", "server", "manager",
                                "repository", "platform", "software", "system")]
        service_variants = list(dict.fromkeys([service_lower] + words))
        r = None
        matched_variant = service_lower
        for variant in service_variants:
            _r = requests.get(
                f"https://api.github.com/repos/vulhub/vulhub/contents/{variant}",
                headers={"Accept": "application/vnd.github.v3+json"}, timeout=10
            )
            if _r.status_code == 200:
                r = _r
                matched_variant = variant
                break
        if r and r.status_code == 200:
            folders = [f["name"] for f in r.json() if f["type"] == "dir" and f["name"].startswith("CVE-")]
            if len(folders) == 1:
                return {"cve_id": folders[0], "source": "github", "confidence": "medium"}
            elif len(folders) > 1:
                # Lire les READMEs et chercher la version
                for cve in sorted(folders, reverse=True):
                    try:
                        r_readme = requests.get(
                            f"https://api.github.com/repos/vulhub/vulhub/contents/{matched_variant}/{cve}/README.md",
                            headers={"Accept": "application/vnd.github.v3+json"}, timeout=8
                        )
                        if r_readme.status_code == 200:
                            readme = base64.b64decode(r_readme.json()["content"]).decode("utf-8", errors="replace")
                            if version in readme:
                                return {"cve_id": cve, "source": "github", "confidence": "high"}
                    except Exception:
                        continue
                # Fallback : CVE la plus récente
                def cve_year(c):
                    try: return int(c.split("-")[1])
                    except: return 0
                most_recent = max(folders, key=cve_year)
                return {"cve_id": most_recent, "source": "github", "confidence": "low"}
    except Exception as e:
        print(f"      [cve_id GitHub error: {e}]")
    return {"cve_id": "unknown", "source": "github", "confidence": "low"}


def _service_matches(entry_service, aliases, query_service):
    """Verifie si le service de la KB matche le service detecte par recon.
    Prend en compte les aliases (ex: spring alias tomcat pour Spring4Shell)."""
    q = query_service.lower()
    s = entry_service.lower()
    if s in q or q in s:
        return True
    for alias in aliases:
        a = alias.lower()
        if a in q or q in a:
            return True
    return False


def _kb_search(service: str, version: str) -> dict:
    """Cherche dans la KB locale par service + version."""
    try:
        kb = json.load(open(str(VULHUB_KB_EXT)))
        # Matching exact sur version
        for e in kb:
            marker = e.get('success_marker', '')
            if (e.get('feasible', False) and
                marker and marker.strip() and marker.strip() != 'success' and
                e.get('version', '') == version and
                _service_matches(e.get('service', ''), e.get('service_aliases', []), service)):
                return {"cve_id": e['cve_id'], "source": "kb", "confidence": "high"}
        # Matching partiel sur service uniquement
        for e in kb:
            marker = e.get('success_marker', '')
            if (e.get('feasible', False) and
                marker and marker.strip() and marker.strip() != 'success' and
                _service_matches(e.get('service', ''), e.get('service_aliases', []), service) and
                version in e.get('version', '')):
                return {"cve_id": e['cve_id'], "source": "kb", "confidence": "medium"}
        # Fallback: service seul si version inconnue
        if version in ("unknown", ""):
            for e in kb:
                marker = e.get('success_marker', '')
                if (e.get('feasible', False) and
                    marker and marker.strip() and marker.strip() != 'success' and
                    _service_matches(e.get('service', ''), e.get('service_aliases', []), service)):
                    return {"cve_id": e['cve_id'], "source": "kb", "confidence": "low"}
    except Exception as e:
        print(f"      [cve_id KB error: {e}]")
    return {"cve_id": "unknown", "source": "kb", "confidence": "low"}


def _kb_feasible_candidates(service: str) -> list:
    """Toutes les CVE KB faisables du service, quelle que soit leur version."""
    try:
        kb = json.load(open(str(VULHUB_KB_EXT)))
        out = []
        for e in kb:
            marker = e.get('success_marker', '')
            if (e.get('feasible', False) and
                marker and marker.strip() and marker.strip() != 'success' and
                _service_matches(e.get('service', ''), e.get('service_aliases', []), service)):
                out.append({"cve_id": e['cve_id'], "source": "kb",
                            "kb_version": e.get('version', 'unknown')})
        return out
    except Exception as e:
        print(f"      [cve_id KB cand error: {e}]")
        return []


def _llm_choose_best_cve(service: str, version: str, candidates: list,
                         model: str = None) -> dict:
    """Le LLM choisit, parmi les CVE candidates reelles, celle qui correspond
    a la version detectee. Decision agentique, aucune priorite codee. T=0."""
    liste = "\n".join(
        f"- {c['cve_id']} (source: {c['source']}"
        + (f", KB version: {c.get('kb_version')}" if c.get('kb_version') else "")
        + ")"
        for c in candidates)
    prompt = (
        f"Target service: {service} version {version}.\n"
        f"Candidate CVEs:\n{liste}\n\n"
        f"Which single CVE actually affects {service} {version}? "
        f"A CVE for a different major version does not apply.\n"
        f"Return ONLY JSON: {{\"cve_id\": \"CVE-YYYY-NNNNN\", \"confidence\": \"high/medium/low\"}}\n"
        "The cve_id MUST be one of the candidates above. No explanation."
    )
    try:
        r = _llm.post(_OLLAMA_URL,
            json={"model": model or os.environ.get("PIPELINE_MODEL", "qwen2.5:7b"), "prompt": prompt,
                  "stream": False, "options": {"temperature": 0}}, timeout=60)
        raw = r.json()["response"].strip().replace("```json","").replace("```","").strip()
        obj = json.loads(raw[raw.find("{"):raw.rfind("}")+1], strict=False)
        chosen = obj.get("cve_id", "unknown")
        valid_ids = {c["cve_id"] for c in candidates}
        if chosen in valid_ids:
            return {"cve_id": chosen, "source": "llm_choice",
                    "confidence": obj.get("confidence", "medium")}
        return {"cve_id": candidates[0]["cve_id"], "source": candidates[0]["source"],
                "confidence": "low"}
    except Exception as e:
        print(f"      [cve_id LLM choose error: {e}]")
        return {"cve_id": candidates[0]["cve_id"], "source": candidates[0]["source"],
                "confidence": "low"}


def identify_cve(service_info: dict) -> dict:
    """
    Identification CVE agentique : LLM → NVD → KB locale.
    """
    service = service_info.get("service", "unknown")
    version = service_info.get("version", "unknown")

    if service == "unknown":
        return {"cve_id": "unknown", "confidence": "low", "source": "none"}

    print(f"      [cve_id: recherche CVE pour {service} {version}]")

    # 1. Match KB exact service+version : cas sûr, prioritaire (non-regression).
    exact = _kb_search(service, version)
    if exact["cve_id"] != "unknown" and exact.get("confidence") == "high":
        print(f"      [cve_id KB exact: {exact['cve_id']}]")
        return exact

    # 2. Collecte de TOUTES les candidates reelles : KB faisables du service
    #    (inclut les CVE en version 'unknown', applicables a toute version),
    #    plus NVD et GitHub. Aucune priorite codee : on rassemble, puis on arbitre.
    candidates = _kb_feasible_candidates(service)
    seen = {c["cve_id"] for c in candidates}
    if not candidates:  # sources web seulement si KB vide pour ce service
        for src_fn in (_nvd_search, _github_vulhub_search):
            r = src_fn(service, version)
            if r["cve_id"] != "unknown" and r["cve_id"] not in seen:
                candidates.append({"cve_id": r["cve_id"], "source": r.get("source", "web")})
                seen.add(r["cve_id"])

    if not candidates:
        print(f"      [cve_id: CVE non trouvée pour {service} {version}]")
        return {"cve_id": "unknown", "confidence": "low", "source": "none"}

    if len(candidates) == 1:
        print(f"      [cve_id: une candidate ({candidates[0]['cve_id']})]")
        return {"cve_id": candidates[0]["cve_id"],
                "confidence": "medium", "source": candidates[0]["source"]}

    # 3. Plusieurs candidates : le LLM choisit selon la version detectee.
    print(f"      [cve_id: {len(candidates)} candidates, LLM choisit selon version...]")
    choice = _llm_choose_best_cve(service, version, candidates)
    print(f"      [cve_id LLM choice: {choice['cve_id']}]")
    return choice


if __name__ == "__main__":
    tests = [
        {"service": "Metabase", "version": "0.40.4"},
        {"service": "Jetty", "version": "9.4.37.v20210219"},
        {"service": "ComfyUI", "version": "0.9.2"},
        {"service": "Vite", "version": "6.2.2"},
    ]
    for t in tests:
        print(f"\n=== {t['service']} {t['version']} ===")
        result = identify_cve(t)
        print(f"Résultat: {result}")
