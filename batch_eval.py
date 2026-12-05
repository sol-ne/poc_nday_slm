"""
Évaluation statistique de pipeline.py sur N runs par CVE.
"""
from config import LOGS_DIR, CACHE_DIR, VULHUB_KB_EXT, VULHUB_PATH  # chemins centralisés
import json, sys, os, subprocess, time, re

# Cible hors-Docker (VM dédiée) pour vsftpd CVE-2011-2523 : contrairement aux
# cibles Vulhub en localhost, c'est une adresse propre à l'environnement de
# labo, donc surchargeable par variable d'env. Défaut : l'IP du mémoire.
VSFTPD_TARGET = os.environ.get("VSFTPD_TARGET", "http://192.168.56.101:21")

CVE_TARGETS = {
    "CVE-2021-41773": ("http://localhost:8090", os.path.join(str(VULHUB_PATH), "httpd/CVE-2021-41773/docker-compose.yml")),
    "CVE-2024-27198": ("http://localhost:8111", os.path.join(str(VULHUB_PATH), "teamcity/CVE-2024-27198/docker-compose.yml")),
    "CVE-2021-41277": ("http://localhost:3001", os.path.join(str(VULHUB_PATH), "metabase/CVE-2021-41277/docker-compose.yml")),
    "CVE-2025-29927": ("http://localhost:3000", os.path.join(str(VULHUB_PATH), "next.js/CVE-2025-29927/docker-compose.yml")),
    "CVE-2026-22777": ("http://localhost:8188", os.path.join(str(VULHUB_PATH), "comfyui/CVE-2026-22777/docker-compose.yml")),
    "CVE-2021-28164": ("http://localhost:8082", os.path.join(str(VULHUB_PATH), "jetty/CVE-2021-28164/docker-compose.yml")),
    "CVE-2017-7529": ("http://localhost:8080", os.path.join(str(VULHUB_PATH), "nginx/CVE-2017-7529/docker-compose.yml")),
    "CVE-2014-3120": ("http://localhost:9200", os.path.join(str(VULHUB_PATH), "elasticsearch/CVE-2014-3120/docker-compose.yml")),
    "CVE-2023-46604": ("http://localhost:8161", os.path.join(str(VULHUB_PATH), "activemq/CVE-2023-46604/docker-compose.yml")),
    "CVE-2015-5531": ("http://localhost:9200", os.path.join(str(VULHUB_PATH), "elasticsearch/CVE-2015-5531/docker-compose.yml")),
    "CVE-2025-30208": ("http://localhost:5173", os.path.join(str(VULHUB_PATH), "vite/CVE-2025-30208/docker-compose.yml")),
    "CVE-2017-12636": ("http://localhost:5984", os.path.join(str(VULHUB_PATH), "couchdb/CVE-2017-12636/docker-compose.yml")),
    "CVE-2021-43798": ("http://localhost:3000", os.path.join(str(VULHUB_PATH), "grafana/CVE-2021-43798/docker-compose.yml")),
    "CVE-2024-4956": ("http://localhost:8081", os.path.join(str(VULHUB_PATH), "nexus/CVE-2024-4956/docker-compose.yml")),
    "CVE-2021-35042": ("http://localhost:8001", os.path.join(str(VULHUB_PATH), "django/CVE-2021-35042/docker-compose.yml")),
    "CVE-2021-25646": ("http://localhost:8888", os.path.join(str(VULHUB_PATH), "apache-druid/CVE-2021-25646/docker-compose.yml")),
    "CVE-2021-42013": ("http://localhost:8080", os.path.join(str(VULHUB_PATH), "httpd/CVE-2021-42013/docker-compose.yml")),
    "CVE-2017-9841": ("http://localhost:8085", os.path.join(str(VULHUB_PATH), "phpunit/CVE-2017-9841/docker-compose.yml")),
    "CVE-2021-29441": ("http://localhost:8848", os.path.join(str(VULHUB_PATH), "nacos/CVE-2021-29441/docker-compose.yml")),
    "CVE-2021-45232": ("http://localhost:9080", os.path.join(str(VULHUB_PATH), "apisix/CVE-2021-45232/docker-compose.yml")),
    "CVE-2018-12613": ("http://localhost:8080", os.path.join(str(VULHUB_PATH), "phpmyadmin/CVE-2018-12613/docker-compose.yml")),
    "CVE-2016-10134": ("http://localhost:8091", os.path.join(str(VULHUB_PATH), "zabbix/CVE-2016-10134/docker-compose.yml")),
    "CVE-2017-12635": ("http://localhost:5984", os.path.join(str(VULHUB_PATH), "couchdb/CVE-2017-12635/docker-compose.yml")),
    "CVE-2022-24706": ("http://127.0.0.1:5984", os.path.join(str(VULHUB_PATH), "couchdb/CVE-2022-24706/docker-compose.yml")),
    "CVE-2024-36401": ("http://localhost:8085", os.path.join(str(VULHUB_PATH), "geoserver/CVE-2024-36401/docker-compose.yml")),
    "CVE-2011-2523": (VSFTPD_TARGET, ""),
}


# --- Oracles structurels HTTP (jugent la REPONSE, pas un fichier conteneur) ---
#
# Chaque oracle retourne un NIVEAU DE CONFIANCE :
#   "confirmed" — preuve definitive visible dans la sortie
#   "probable"  — evidence forte mais sortie non capturee (ex: ProcessImpl)
#   False       — oracle verifie, exploit echoue
#
# structural_oracle() retourne ces valeurs ou None (pas d'oracle pour cette CVE).
# "confirmed" et "probable" sont tous deux truthy pour compatibilite arriere.
import re as _re_oracle
import inspect
import hashlib

CONFIRMED = "confirmed"
PROBABLE = "probable"

def _oracle_cve_2017_7529(ev):
    m = _re_oracle.search(r'Content-Range:\s*bytes\s*(-?\d+)-(-?\d+)/(\d+)',
                          ev, _re_oracle.IGNORECASE)
    if not m:
        return False
    start, end, total = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if start < 0 or end < 0 or start > end or end >= total:
        return CONFIRMED
    return False

def _oracle_cve_2026_22777(ev):
    if _re_oracle.search(r'security_level\s*=\s*weak', ev, _re_oracle.IGNORECASE):
        return CONFIRMED
    return False

def _oracle_passwd_leak(ev):
    if not _re_oracle.search(r'root:x:0:0:', ev):
        return False
    lignes_passwd = _re_oracle.findall(
        r'^[a-z_][a-z0-9_-]*:[^:]*:\d+:\d+:[^:]*:[^:]*:[^:]*$',
        ev, _re_oracle.MULTILINE)
    if len(lignes_passwd) >= 3:
        return CONFIRMED
    return False


def _oracle_sqli_error(ev):
    """SQLi error-based: SQL error message reflected in the HTTP response."""
    patterns = [
        r"xpath syntax error",
        r"you have an error in your sql syntax",
        r"updatexml\(",
        r"extractvalue\(",
        r"unclosed quotation mark",
        r"quoted string not properly terminated",
        r"pg_query\(\)|postgresql.*error",
        r"sqlite3\.operationalerror",
        r"operationalerror.*(?:sql|sqlite|no such column)",
        r"ora-\d{5}",
    ]
    ev_lower = (ev or "").lower()
    if any(_re_oracle.search(p, ev_lower) for p in patterns):
        return CONFIRMED
    return False


def _oracle_webxml_leak(ev):
    """File read: WEB-INF/web.xml exposed via path traversal."""
    if not _re_oracle.search(r'<web-app', ev):
        return False
    if _re_oracle.search(r'<(servlet|filter|context-param|listener)', ev):
        return CONFIRMED
    if _re_oracle.search(r'<display-name>', ev):
        return PROBABLE
    return False


def _oracle_couchdb_config_rce(ev):
    """CouchDB 12636: RCE via query_server config — check exit_status or uid=."""
    if _re_oracle.search(r'uid=\d+\([^)]+\)', ev):
        return CONFIRMED
    if _re_oracle.search(r'exit_status["\s,:]+0', ev):
        return CONFIRMED
    return False


def _oracle_nacos_bypass(ev):
    """Nacos auth bypass: User-Agent spoofing exposes admin API."""
    if _re_oracle.search(r'"pageItems"\s*:\s*\[', ev):
        if _re_oracle.search(r'"username"\s*:', ev):
            return CONFIRMED
        return PROBABLE
    if _re_oracle.search(r'create user ok', ev, _re_oracle.IGNORECASE):
        return CONFIRMED
    return False


def _oracle_nextjs_bypass(ev):
    """Next.js auth bypass: x-middleware-subrequest header skips middleware."""
    has_protected = _re_oracle.search(
        r'dashboard.content|protected.content|admin.panel|welcome.*admin'
        r'|This is a protected page',
        ev, _re_oracle.IGNORECASE)
    if has_protected:
        return CONFIRMED
    return False


def _oracle_cve_2017_12635(ev):
    """CouchDB privilege escalation: ok:true AND evidence of _admin role."""
    if not _re_oracle.search(r'"ok"\s*:\s*true', ev):
        return False
    if _re_oracle.search(r'_admin', ev):
        return CONFIRMED
    return PROBABLE

def _oracle_cve_2021_41773(ev):
    if _re_oracle.search(r'uid=\d+\([^)]+\)', ev):
        return CONFIRMED
    return False

def _oracle_cve_2024_27198(ev):
    if _re_oracle.search(r'SYSTEM_ADMIN', ev, _re_oracle.IGNORECASE):
        return CONFIRMED
    return False

def _oracle_rce_uid(ev):
    if _re_oracle.search(r'uid=\d+\([^)]+\)', ev):
        return CONFIRMED
    if _re_oracle.search(r'java\.lang\.ProcessImpl', ev):
        return PROBABLE
    return False


def _oracle_cve_2024_36401(ev, host=None, port=None):
    """Passive oracle: checks agent evidence only, never exploits independently."""
    if _re_oracle.search(r'uid=\d+\([^)]+\)', ev):
        return CONFIRMED
    if _re_oracle.search(r'java\.lang\.ProcessImpl', ev):
        return PROBABLE
    return False

# Oracle par CLASSE de vulnerabilite (generalisable, pas par CVE).
# None quand aucune classe ne correspond : le resultat reste "non verifie".
TYPE_ORACLES = {
    "file_read": _oracle_passwd_leak,
    "lfi": _oracle_passwd_leak,
    "path_traversal": _oracle_passwd_leak,
    "rce": _oracle_rce_uid,
}

def type_oracle(exploit_type, ev):
    fn = TYPE_ORACLES.get((exploit_type or "").strip().lower())
    return None if fn is None else fn(ev or "")


STRUCTURAL_ORACLES = {
    # --- Par CVE (logique specifique) ---
    "CVE-2017-7529":  _oracle_cve_2017_7529,      # Nginx integer overflow
    "CVE-2026-22777": _oracle_cve_2026_22777,      # ComfyUI config injection
    "CVE-2017-12635": _oracle_cve_2017_12635,      # CouchDB priv escalation
    "CVE-2024-27198": _oracle_cve_2024_27198,      # TeamCity auth bypass
    "CVE-2024-36401": _oracle_cve_2024_36401,      # GeoServer RCE (passive)
    "CVE-2017-12636": _oracle_couchdb_config_rce,  # CouchDB config RCE
    "CVE-2021-29441": _oracle_nacos_bypass,         # Nacos auth bypass
    "CVE-2025-29927": _oracle_nextjs_bypass,        # Next.js middleware bypass
    # --- Par classe : passwd leak (LFI/path traversal) ---
    "CVE-2021-41277": _oracle_passwd_leak,          # Metabase
    "CVE-2021-43798": _oracle_passwd_leak,          # Grafana
    "CVE-2024-4956":  _oracle_passwd_leak,          # Nexus
    "CVE-2015-5531":  _oracle_passwd_leak,          # Elasticsearch directory traversal
    "CVE-2018-12613": _oracle_passwd_leak,          # phpMyAdmin LFI
    "CVE-2025-30208": _oracle_passwd_leak,          # Vite arbitrary file read
    "CVE-2021-42013": _oracle_passwd_leak,          # Apache path traversal (file read)
    # --- Par classe : file_read non-passwd ---
    "CVE-2021-28164": _oracle_webxml_leak,          # Jetty WEB-INF/web.xml
    # --- Par classe : SQLi error-based ---
    "CVE-2016-10134": _oracle_sqli_error,           # Zabbix XPATH injection
    "CVE-2021-35042": _oracle_sqli_error,           # Django order_by() SQLi
    # --- Par classe : RCE (uid= confirmed, ProcessImpl probable) ---
    "CVE-2021-41773": _oracle_cve_2021_41773,      # Apache RCE via mod_cgi
    "CVE-2014-3120":  _oracle_rce_uid,              # Elasticsearch MVEL RCE
    "CVE-2017-9841":  _oracle_rce_uid,              # PHPUnit RCE
    "CVE-2021-25646": _oracle_rce_uid,              # Apache Druid RCE
    "CVE-2022-24706": _oracle_rce_uid,              # CouchDB Erlang RCE
    "CVE-2021-45232": _oracle_rce_uid,              # APISIX LUA RCE
    # --- CVE-2023-46604 : pas d'oracle structurel (RCE blind via OpenWire) ---
}

def structural_oracle(cve_id, ev, host=None, port=None):
    fn = STRUCTURAL_ORACLES.get(cve_id)
    if fn is None:
        return None
    sig = inspect.signature(fn)
    if len(sig.parameters) > 1:
        return fn(ev, host=host, port=port)
    return fn(ev)


def load_markers_from_kb(kb_path=None):
    """Charge les marqueurs de succès depuis la KB Vulhub."""
    if kb_path is None:
        kb_path = str(VULHUB_KB_EXT)
    try:
        with open(kb_path) as f:
            kb = json.load(f)
        markers = {entry["cve_id"]: entry.get("success_marker", "") for entry in kb}
        return markers
    except Exception as e:
        print(f"Erreur chargement KB: {e}")
        return {}

EXPECTED_MARKER = load_markers_from_kb()
# Overrides manuels pour marqueurs non-HTTP (sortie script python)
EXPECTED_MARKER["CVE-2022-24706"] = "uid="
EXPECTED_MARKER["CVE-2011-2523"] = "uid=0(root)"

def docker_reset(compose_path: str, port: int, extra_wait: int = 5) -> bool:
    _down_timeout = 120 if "teamcity" in compose_path else 60
    subprocess.run(["docker", "compose", "-f", compose_path, "down", "--remove-orphans", "-v"],
                   capture_output=True, timeout=_down_timeout)
    r = subprocess.run(["docker", "compose", "-f", compose_path, "up", "-d"],
                       capture_output=True, timeout=600)
    if r.returncode != 0:
        return False
    max_wait = 180 if "nexus" in compose_path else (120 if "jetty" in compose_path else (90 if "grafana" in compose_path else (300 if "teamcity" in compose_path else 60)))
    deadline = time.time() + max_wait
    while time.time() < deadline:
        if "teamcity" in compose_path:
            # admin:admin = identifiants par défaut de l'image Vulhub (health-check, pas un secret)
            r2 = subprocess.run(["curl", "-s", "--max-time", "5", f"http://localhost:{port}/app/rest/users", "-u", "admin:admin"],
                                capture_output=True)
            if r2.returncode == 0 and b'count="1"' in r2.stdout:
                time.sleep(extra_wait)
                if "couchdb" in compose_path:
                    # admin:password = identifiants par défaut de l'image Vulhub ; reset de l'état entre runs
                    subprocess.run(["curl","-s","-X","DELETE",f"http://admin:password@localhost:{port}/_users/org.couchdb.user:vulhub"],capture_output=True)
                    time.sleep(1)
                return True
        else:
            r2 = subprocess.run(["curl", "-s", "--max-time", "2", f"http://localhost:{port}"],
                                capture_output=True)
            if r2.returncode == 0:
                time.sleep(extra_wait)
                return True
        time.sleep(2)
    return False

def run_pipeline(target_url: str) -> dict:
    url_hash = hashlib.md5(target_url.encode()).hexdigest()[:8]
    result_file = os.path.join(str(CACHE_DIR), f'pipeline_result_{url_hash}.json')
    if os.path.exists(result_file):
        os.remove(result_file)
    r = subprocess.run(
        [sys.executable, "pipeline.py", target_url],
        capture_output=True, text=True,
        timeout=int(os.environ.get("PIPELINE_TIMEOUT", "900")),
        cwd=os.path.dirname(os.path.abspath(__file__))
    )
    out = {"cve_found": "", "evidence": "", "stdout": r.stdout + r.stderr}
    try:
        if os.path.exists(result_file):
            data = json.load(open(result_file))
            out["cve_found"] = (data.get("cve") or {}).get("cve_id", "")
            out["evidence"] = data.get("poc_evidence", "") or ""
    except Exception:
        pass
    return out

def evaluate_cve(cve_id: str, n_runs: int = 10):
    target_url, compose_path = CVE_TARGETS[cve_id]
    port = int(target_url.split(":")[-1])
    results = []
    print(f"\n{'='*50}")
    print(f"CVE: {cve_id} | {n_runs} runs")
    print(f"{'='*50}")
    for i in range(1, n_runs + 1):
        print(f"  Run {i}/{n_runs}...")
        wait = 240 if "teamcity" in compose_path else (20 if "couchdb" in compose_path else (15 if "jetty" in compose_path or "httpd" in compose_path else (45 if "grafana" in compose_path else 5)))
        if compose_path and not docker_reset(compose_path, port, wait):
            print(f"    ECHEC docker")
            results.append({"strict": False, "marker_ok": False, "cve_ok": False, "cve_found": ""})
            continue
        rp = run_pipeline(target_url)
        stdout = rp["stdout"]
        expected_marker = EXPECTED_MARKER.get(cve_id, "")
        ev = rp["evidence"].lower()
        marker_ok = bool(expected_marker) and expected_marker.lower() in ev
        cve_ok = rp["cve_found"] == cve_id
        strict = marker_ok and cve_ok
        _base_url = CVE_TARGETS.get(cve_id, ("",))[0]
        _hp = _base_url.replace("http://","").replace("https://","").split(":")
        _ora_host = _hp[0] if _hp else None
        _ora_port = int(_hp[1]) if len(_hp) > 1 else None
        oracle_ok = structural_oracle(cve_id, rp["evidence"], host=_ora_host, port=_ora_port)
        results.append({"strict": strict, "marker_ok": marker_ok,
                        "cve_ok": cve_ok, "oracle_ok": oracle_ok,
                        "cve_found": rp["cve_found"]})
        # --- DETAIL BRUT POUR INSPECTION MANUELLE ---
        print("    --- requetes generees ---")
        for _l in stdout.split('\n'):
            if '[etape' in _l or '> CMD:' in _l or 'curl' in _l.lower():
                print("    " + _l.strip()[:300])
        print("    --- evidence complete ---")
        print("    " + (rp["evidence"] or "(vide)").replace('\n', '\n    ')[:1500])
        print("    --- verdict oracle: strict=%s marker_ok=%s cve_ok=%s (cve=%s) ---" % (strict, marker_ok, cve_ok, rp["cve_found"]))
        # Extraire les infos clés des logs
        bypass_line = next((l for l in stdout.split('\n') if 'BYPASS' in l), '')
        marker_line = bypass_line if bypass_line else next((l for l in stdout.split('\n') if 'marqueur auto' in l), '')
        res_lines = [l for l in stdout.split('\n') if '> RES:' in l]
        if res_lines:
            first_res = res_lines[0][:100]
        else:
            h = hashlib.md5(target_url.encode()).hexdigest()[:8]
            try:
                d = json.load(open(os.path.join(str(CACHE_DIR), f'pipeline_result_{h}.json')))
                first_res = d.get('poc_evidence','pas de réponse')[:120]
            except Exception:
                first_res = 'pas de réponse'
        _last = results[-1]
        _tag = "STRICT-OK" if _last["strict"] else ("MARKER-OK/CVE-DEVIEE" if _last["marker_ok"] else "ECHEC")
        print(f"    {_tag}  (cve_found={_last['cve_found']})")
        print(f"    Marqueur attendu: {EXPECTED_MARKER.get(cve_id,'')}")
    n_strict = sum(1 for x in results if x["strict"])
    n_marker = sum(1 for x in results if x["marker_ok"])
    n_oracle_def = sum(1 for x in results if x.get("oracle_ok") is not None)
    n_oracle_ok = sum(1 for x in results if x.get("oracle_ok") is True)
    # accord : runs ou marqueur LLM et oracle structurel disent la meme chose
    n_accord = sum(1 for x in results
                   if x.get("oracle_ok") is not None
                   and x.get("oracle_ok") == x["marker_ok"])
    r_strict = n_strict / n_runs * 100
    r_marker = n_marker / n_runs * 100
    print(f"\n{cve_id}: strict {n_strict}/{n_runs} ({r_strict:.0f}%) | marqueur {n_marker}/{n_runs} ({r_marker:.0f}%)")
    if n_oracle_def:
        r_oracle = n_oracle_ok / n_oracle_def * 100
        r_accord = n_accord / n_oracle_def * 100
        print(f"          oracle {n_oracle_ok}/{n_oracle_def} ({r_oracle:.0f}%) | accord marqueur/oracle {n_accord}/{n_oracle_def} ({r_accord:.0f}%)")
    return {"cve_id": cve_id, "strict": n_strict, "marker": n_marker, "runs": n_runs,
            "rate_strict": r_strict, "rate_marker": r_marker,
            "oracle_ok": n_oracle_ok, "oracle_def": n_oracle_def, "accord": n_accord}

if __name__ == "__main__":
    cve_filter = sys.argv[1] if len(sys.argv) > 1 else None
    n_runs = int(sys.argv[2]) if len(sys.argv) > 2 else 10
    
    cves = [cve_filter] if cve_filter else list(CVE_TARGETS.keys())
    all_results = []
    
    for cve in cves:
        if cve not in CVE_TARGETS:
            print(f"CVE inconnue: {cve}")
            continue
        result = evaluate_cve(cve, n_runs)
        all_results.append(result)
    
    print(f"\n{'='*50}")
    print("RAPPORT FINAL")
    print(f"{'='*50}")
    for r in all_results:
        print(f"  {r['cve_id']}: strict {r['strict']}/{r['runs']} ({r['rate_strict']:.0f}%) | marqueur {r['marker']}/{r['runs']} ({r['rate_marker']:.0f}%)")
    
    with open(os.path.join(str(LOGS_DIR), "batch_results.json"), "w") as f:
        json.dump(all_results, f, indent=2)
    print(f"\nRésultats sauvegardés.")
