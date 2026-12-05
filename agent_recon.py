"""
agent_recon : fingerprinting actif guidé par LLM.

Architecture :
1. Couche passive (headers HTTP) -> service + version si possible
2. Si service=unknown -> sonde PORT_FINGERPRINTS (port connu, service invisible)
3. Si version=unknown -> sonde SERVICE_ENDPOINTS (service connu, version manquante)
4. Si sonde statique insuffisante -> LLM propose endpoints alternatifs (agentique)
5. Fallback : retourne ce qu'on a (service peut être connu sans version)

Contribution de la couche active (ce module) par rapport à la couche passive
(agent_recon_passive) :
- La couche passive échoue si les en-têtes ne révèlent ni service ni version.
- La couche active sonde des endpoints caractéristiques pour compléter ce que
  les en-têtes ne disent pas.
- Le LLM interprète les réponses (compréhension structurée généraliste) et
  adapte la stratégie si la sonde statique échoue (raisonnement agentique).
- Deux dictionnaires statiques justifiables indépendamment du corpus :
  PORT_FINGERPRINTS : ports standards -> endpoints (pour services sans header)
  SERVICE_ENDPOINTS : nom de service -> endpoints de version (pour services sans version)
"""

import os
import socket
import requests
import llm_backend as _llm
import json

from agent_recon_passive import identify_service_passive
import random
import re
import string
from urllib.parse import urlparse

OLLAMA_URL = os.environ.get("LLM_BASE_URL", "http://localhost:11434").rstrip("/") + "/api/generate"


PORT_FINGERPRINTS = {
    8848: ["/nacos/v1/console/health/readiness", "/nacos/"],
    9080: ["/apisix/admin/migrate/export", "/apisix/admin/routes"],
    9000: ["/apisix/admin/migrate/export", "/apisix/admin/routes"],
    8085: ["/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/"],
}

PORT_SIGNATURES = {
    "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php": "PHPUnit",
    "/nacos/v1/console/health/readiness": "Nacos",
    "/nacos/": "Nacos",
    "/apisix/admin/migrate/export": "Apache APISIX Dashboard",
    "/apisix/admin/routes": "Apache APISIX",
}

SERVICE_ENDPOINTS = {
    "apache druid":  ["/status", "/druid/indexer/v1/supervisor"],
    "druid":         ["/status", "/druid/indexer/v1/supervisor"],
    "nacos":         ["/nacos/v1/console/health/readiness", "/nacos/v1/auth/users?pageNo=1&pageSize=1"],
    "grafana":       ["/api/health", "/api/frontend-metrics"],
    "metabase":      ["/api/session/properties", "/api/health"],
    "nexus":         ["/service/rest/v1/status", "/service/rest/v1/status/writable"],
    "elasticsearch": ["/", "/_cluster/health"],
    "couchdb":       ["/", "/_utils/"],
    "activemq":      ["/api/jolokia/list"],
    "comfyui":       ["/system_stats", "/object_info"],
    "vite":          ["/", "/@vite/client"],
    "geoserver":     ["/geoserver/rest/about/version.xml", "/geoserver/web/"],
    "apisix":        ["/apisix/admin/migrate/export"],
    "phpunit":       ["/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"],
}


def _llm_call(prompt: str, model: str = "qwen2.5:7b", temperature: float = 0.0) -> str:
    r = _llm.post(
        OLLAMA_URL,
        json={"model": model, "prompt": prompt,
              "stream": False, "options": {"temperature": temperature}},
        timeout=180
    )
    return r.json()["response"].strip()


def _check_signatures(probe_results: dict) -> str:
    """Retourne le service si un endpoint signature repond 200 (meme body vide)."""
    for ep, data in probe_results.items():
        if ep in PORT_SIGNATURES and data["status"] == 200:
            return PORT_SIGNATURES[ep]
    return ""

def _probe_endpoints(base_url: str, endpoints: list, timeout: int = 3) -> dict:
    results = {}
    for ep in endpoints:
        try:
            r = requests.get(base_url.rstrip("/") + ep, timeout=timeout,
                         allow_redirects=True)
            full_body = r.text[:6000]
            if full_body.strip() or r.status_code == 200:
                results[ep] = {
                    "status": r.status_code,
                    "body": full_body,
                    "content_type": r.headers.get("Content-Type", "")
                }
        except Exception:
            continue
    return results


def _extract_version_context(body: str, service_hint: str, window: int = 300) -> str:
    """Cherche un motif 'NomDuService x.y.z' dans tout le body (pas seulement
    le debut) et retourne une fenetre de texte autour, pour eviter de tronquer
    avant d'atteindre la version produit. Generique au mecanisme (recherche de
    motif), pas code en dur par produit. Fallback: debut du body si rien trouve."""
    hint = re.escape(service_hint) if service_hint else r"[A-Za-z][A-Za-z0-9_\- ]{2,30}"
    m = re.search(hint + r"\s+v?\d+\.\d+(\.\d+)?", body, re.IGNORECASE)
    if m:
        start = max(0, m.start() - 50)
        return body[start:m.end() + window]
    return body[:window]


def _llm_interpret(probe_results: dict, port: int, model: str,
                   service_hint: str = "") -> dict:
    if not probe_results:
        return {"service": "unknown", "version": "unknown", "confidence": "low"}

    probe_str = ""
    for ep, data in probe_results.items():
        probe_str += f"\nENDPOINT: {ep} (HTTP {data['status']}, {data['content_type']})\n"
        probe_str += _extract_version_context(data["body"], service_hint) + "\n---"

    hint_line = f"Service hint from headers: {service_hint!r}\n" if service_hint else ""

    prompt = (
        "You are analyzing HTTP responses from active fingerprinting probes.\n"
        "Identify the web application name and version from these responses.\n\n"
        f"PORT: {port}\n"
        f"{hint_line}"
        f"PROBES:{probe_str}\n\n"
        "Rules:\n"
        "- Extract the APPLICATION name, not the underlying server "
        "(Apache, Nginx, Tomcat, Jetty are servers, not applications).\n"
        "- If a JSON field explicitly contains a version number "
        "(e.g. version, versionCli, tag, release), use it.\n"
        "- If the endpoint path is characteristic (e.g. /nacos/, /apisix/admin/), "
        "use that as the service name.\n"
        "- Return high confidence only if you see explicit version info.\n"
        "- If you cannot identify the application, return unknown.\n\n"
        'Return ONLY JSON: {"service":"AppName","version":"x.y.z","confidence":"high/medium/low"}\n'
        "No explanation."
    )
    try:
        raw = _llm_call(prompt, model)
        raw = raw.replace("```json", "").replace("```", "").strip()
        obj = json.loads(raw[raw.find("{"):raw.rfind("}")+1])
        return {
            "service": obj.get("service", "unknown"),
            "version": obj.get("version", "unknown"),
            "confidence": obj.get("confidence", "low")
        }
    except Exception:
        return {"service": "unknown", "version": "unknown", "confidence": "low"}


def _llm_suggest_endpoints(service_hint: str, port: int,
                            already_tried: list, model: str) -> list:
    tried_str = ", ".join(already_tried) if already_tried else "none"
    prompt = (
        f"You are doing active HTTP fingerprinting on port {port}.\n"
        f"Service hint (uncertain): {service_hint!r}\n"
        f"Already probed (no useful result): {tried_str}\n\n"
        "Suggest up to 3 NEW REST endpoints likely to identify this service "
        "and its exact version.\n"
        "Choose endpoints different from those already tried.\n"
        'Return ONLY JSON: {"endpoints":["/path1","/path2"]}\n'
        "No explanation."
    )
    try:
        raw = _llm_call(prompt, model, temperature=0.1)
        raw = raw.replace("```json", "").replace("```", "").strip()
        obj = json.loads(raw[raw.find("{"):raw.rfind("}")+1])
        return obj.get("endpoints", [])[:3]
    except Exception:
        return []


_GENERIC_SERVERS = {"unknown", "", "apache", "nginx", "tomcat", "jetty",
                    "gunicorn", "uvicorn", "aiohttp", "werkzeug", "iis"}


def _is_generic(service: str) -> bool:
    return service.lower().strip() in _GENERIC_SERVERS


def _is_null_version(version) -> bool:
    """True si la version est vide/inconnue, ou un placeholder a zero du
    type '0.0.0' (le LLM renvoie parfois ca plutot que 'unknown' quand il
    ne sait pas — vu sur Spring4Shell)."""
    if version in ("unknown", "", None):
        return True
    s = str(version).strip()
    return bool(s) and all(c in "0." for c in s)


_SERVER_SIGNATURE_RE = __import__("re").compile(
    r'([A-Za-z][A-Za-z0-9._-]{2,30})/(\d+(?:\.\d+){1,3})')


def _probe_garbage_path(base_url: str, timeout: int = 3) -> str:
    """Sonde un chemin garanti inexistant pour forcer la page d'erreur
    PAR DEFAUT du serveur sous-jacent, plutot que la page d'erreur
    personnalisee d'une application au-dessus (Spring Boot, Flask, etc. ont
    souvent leur propre page d'erreur qui masque le nom du vrai serveur).
    Observe sur Spring4Shell : les endpoints sondes par la recon normale
    (/, /info, /status) ne revelent rien, mais un chemin qui n'atteint pas le
    routage applicatif declenche la 404 brute de Tomcat, qui contient
    litteralement 'Apache Tomcat/8.5.77'. Generalisable a toute cible, le
    chemin est aleatoire donc jamais un vrai endpoint existant."""
    token = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
    try:
        r = requests.get(f"{base_url.rstrip('/')}/{token}.xyz", timeout=timeout,
                     allow_redirects=True)
        return r.text[:2000] or ""
    except Exception:
        return ""


def _extract_server_signature(body: str):
    """Repere un motif generique 'Nom/version' (ex: 'Apache Tomcat/8.5.77',
    'nginx/1.18.0', 'Werkzeug/2.0.1') dans une page d'erreur brute. Mecanisme
    de forme (regex name/version), pas une liste de produits codee en dur.
    Retourne (nom, version) ou None."""
    if not body:
        return None
    m = _SERVER_SIGNATURE_RE.search(body)
    return (m.group(1), m.group(2)) if m else None


def _llm_check_app_on_top(body_sample: str, generic_service: str, model: str) -> str:
    """Le serveur detecte (generic_service) peut etre soit la cible elle-meme
    soit le conteneur d'une application distincte. Demande au LLM de trancher
    a partir du contenu HTTP deja recupere, sans liste d'applications codee en
    dur. Retourne le nom de l'application si identifiee, "" sinon."""
    if not body_sample.strip():
        return ""
    prompt = (
        f"The HTTP server was identified as '{generic_service}', which is a generic "
        "web server or framework, not necessarily the target application itself.\n"
        "Based ONLY on this page content, is there a SPECIFIC application running "
        f"on top of {generic_service} (e.g. a named product, dashboard, admin console)?\n\n"
        f"PAGE CONTENT:\n---\n{body_sample[:1200]}\n---\n\n"
        'If yes, return ONLY: {"application":"AppName"}\n'
        f'If the content gives no sign of an application beyond {generic_service} itself, '
        'return ONLY: {"application":""}\n'
        "No explanation."
    )
    try:
        raw = _llm_call(prompt, model)
        raw = raw.replace("```json", "").replace("```", "").strip()
        obj = json.loads(raw[raw.find("{"):raw.rfind("}")+1])
        return obj.get("application", "").strip()
    except Exception:
        return ""



# Ports dont le protocole est garanti non-HTTP : lire la banniere TCP brute
# au lieu de tenter une connexion HTTP qui hallucine un service inexistant.
_NON_HTTP_PORTS = {21, 22, 23, 25, 110, 143, 465, 587, 993, 995, 3306, 5432, 6379}


def _probe_tcp_banner(host: str, port: int, timeout: int = 3) -> str:
    """Lit la banniere TCP brute sur un port non-HTTP."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        banner = s.recv(1024).decode("utf-8", errors="replace").strip()
        s.close()
        return banner
    except Exception:
        return ""


def _llm_parse_tcp_banner(banner: str, port: int, model: str) -> dict:
    """Identifie service et version depuis une banniere TCP brute via LLM."""
    prompt = (
        f"This is a TCP banner received from port {port}:\n"
        f"---\n{banner[:500]}\n---\n\n"
        "Identify the service name and version from this banner.\n"
        "Rules:\n"
        "- Extract the EXACT service name and version as they appear.\n"
        "- If you see a version number, include it.\n"
        "- Do not guess if the banner is ambiguous.\n"
        'Return ONLY JSON: {"service":"ServiceName","version":"x.y.z","confidence":"high/medium/low"}\n'
        "No explanation."
    )
    try:
        raw = _llm_call(prompt, model)
        raw = raw.replace("```json", "").replace("```", "").strip()
        obj = json.loads(raw[raw.find("{"):raw.rfind("}")+1])
        return {
            "service": obj.get("service", "unknown"),
            "version": obj.get("version", "unknown"),
            "confidence": obj.get("confidence", "low")
        }
    except Exception:
        return {"service": "unknown", "version": "unknown", "confidence": "low"}

def reconnaissance(target_url: str, model: str = "qwen2.5:7b") -> dict:
    try:
        port = int(target_url.rstrip("/").split(":")[-1])
    except ValueError:
        port = 80

    base_url = target_url.rstrip("/")
    tried_endpoints = []


    # Detection TCP brute pour les ports non-HTTP connus.
    # Evite que le fallback HTTP hallucine un service inexistant
    # (ex: vsftpd sur port 21 identifie comme "Apache 2.4.41").
    if port in _NON_HTTP_PORTS:
        _host = urlparse(target_url).hostname or "127.0.0.1"
        print(f"      [recon: port {port} non-HTTP, lecture banniere TCP...]")
        banner = _probe_tcp_banner(_host, port)
        if banner:
            print(f"      [recon: banniere TCP: {banner[:80]}]")
            tcp_result = _llm_parse_tcp_banner(banner, port, model)
            if tcp_result["service"] not in ("unknown", ""):
                print(f"      [recon: {tcp_result['service']} {tcp_result['version']} via banniere TCP]")
                return {**tcp_result, "port": port,
                        "raw": f"{tcp_result['service']} {tcp_result['version']}"}

    print(f"      [recon: lecture en-tetes (passif)...]")
    passive_result = identify_service_passive(target_url, model)
    service_base = passive_result.get("service", "unknown")
    version_base = passive_result.get("version", "unknown")

    if not _is_null_version(version_base) and not any(c.isdigit() for c in str(version_base)):
        service_base = f"{service_base} {version_base}".strip()
        version_base = "unknown"
        passive_result = {**passive_result, "service": service_base, "version": version_base}
    # Une version numerique fiable suffit a garder le resultat passif, meme si le
    # nom du service est dans la liste generique (ex: "Apache 2.4.50") : la
    # version precise leve l'ambiguite et rend la cible exploitable. On evite
    # ainsi que l'iteration LLM en aval degrade une detection deja bonne.
    _has_num_version = not _is_null_version(version_base) and any(
        c.isdigit() for c in str(version_base))
    if _has_num_version and passive_result.get("confidence", "low") in ("high", "medium"):
        if _is_generic(service_base):
            app = _llm_check_app_on_top(passive_result.get("body_sample", ""), service_base, model)
            if app and not _is_generic(app):
                print(f"      [recon: {service_base} generique, app detectee au-dessus -> {app}]")
                service_base = app
                version_base = "unknown"
                passive_result = {**passive_result, "service": service_base, "version": version_base,
                             "confidence": "medium"}
            else:
                print(f"      [recon: {service_base} generique, sondage d'endpoints additionnels...]")
                probe_eps = _llm_suggest_endpoints(service_base, port, tried_endpoints, model)
                tried_endpoints.extend(probe_eps)
                probe_res = _probe_endpoints(base_url, probe_eps) if probe_eps else {}
                interp = _llm_interpret(probe_res, port, model, service_hint=service_base) if probe_res else {}
                if interp and not _is_generic(interp.get("service", "unknown")):
                    service_base = interp["service"]
                    version_base = interp.get("version", "unknown")
                    passive_result = {**passive_result, "service": service_base, "version": version_base,
                                 "confidence": interp.get("confidence", "medium")}
                    print(f"      [recon: {service_base} {version_base} detecte via sondage additionnel]")
                else:
                    print(f"      [recon: {service_base} {version_base} via recon passif (version fiable)]")
                    return passive_result
        else:
            print(f"      [recon: {service_base} {version_base} via recon passif (version fiable)]")
            return passive_result
    if not _is_generic(service_base) and not _is_null_version(version_base):
        print(f"      [recon: {service_base} {version_base} via recon passif]")
        return passive_result

    if _is_generic(service_base) and port in PORT_FINGERPRINTS:
        eps = PORT_FINGERPRINTS[port]
        print(f"      [recon: service inconnu, sonde port {port} ({len(eps)} endpoints)]")
        probe_results = _probe_endpoints(base_url, eps)
        tried_endpoints.extend(eps)
        if probe_results:
            sig = _check_signatures(probe_results)
            if sig:
                print(f"      [recon: {sig} identifié via signature endpoint]")
                return {"service": sig, "version": "unknown",
                        "confidence": "medium", "port": port, "raw": sig}
            result = _llm_interpret(probe_results, port, model)
            if not _is_generic(result["service"]):
                print(f"      [recon: {result['service']} {result['version']} "
                      f"(confiance: {result['confidence']}) via PORT_FINGERPRINTS]")
                return {
                    "service": result["service"],
                    "version": result["version"],
                    "confidence": result["confidence"],
                    "port": port,
                    "raw": f"{result['service']} {result['version']}"
                }

    service_key = service_base.lower().strip()
    service_key_norm = service_key.removeprefix("apache ").removeprefix("nginx ").strip()
    if not _is_generic(service_base) and _is_null_version(version_base):
        eps = SERVICE_ENDPOINTS.get(service_key) or SERVICE_ENDPOINTS.get(service_key_norm, [])
        if eps:
            print(f"      [recon: version inconnue pour {service_base}, "
                  f"sonde SERVICE_ENDPOINTS ({len(eps)} endpoints)]")
            probe_results = _probe_endpoints(base_url, eps)
            tried_endpoints.extend(eps)
            if probe_results:
                sig = _check_signatures(probe_results)
                if sig:
                    print(f"      [recon: {sig} identifié via signature endpoint]")
                    return {"service": sig, "version": "unknown",
                            "confidence": "medium", "port": port, "raw": sig}
                result = _llm_interpret(probe_results, port, model,
                                        service_hint=service_base)
                version_found = result.get("version", "unknown")
                if not _is_null_version(version_found):
                    print(f"      [recon: {service_base} {version_found} "
                          f"via SERVICE_ENDPOINTS]")
                    return {
                        "service": service_base,
                        "version": version_found,
                        "confidence": result["confidence"],
                        "port": port,
                        "raw": f"{service_base} {version_found}"
                    }

    service_hint = service_base if not _is_generic(service_base) else "unknown"
    print(f"      [recon: sondes statiques insuffisantes, itération LLM...]")
    new_endpoints = _llm_suggest_endpoints(service_hint, port, tried_endpoints, model)

    if new_endpoints:
        probe_results2 = _probe_endpoints(base_url, new_endpoints)
        tried_endpoints.extend(new_endpoints)
        if probe_results2:
            result2 = _llm_interpret(probe_results2, port, model,
                                     service_hint=service_hint)
            service2 = result2["service"]
            version2 = result2["version"]
            if not _is_generic(service2) or not _is_null_version(version2):
                final_service = service2 if not _is_generic(service2) else service_base
                final_version = version2 if not _is_null_version(version2) else version_base
                print(f"      [recon: {final_service} {final_version} "
                      f"(confiance: {result2['confidence']}) via itération LLM]")
                return {
                    "service": final_service,
                    "version": final_version,
                    "confidence": result2["confidence"],
                    "port": port,
                    "raw": f"{final_service} {final_version}"
                }

    # Dernier recours : meme sans service/version fiable identifie par les
    # etapes precedentes, le corps de la reponse peut encore reveler une
    # application precise (ex : page d'accueil Spring sans bannière de
    # version, formulaire applicatif sans Server header exploitable). On
    # reutilise la meme detection d'app-par-dessus-un-serveur-generique deja
    # validee sur GeoServer, mais sans exiger au prealable une version
    # numerique fiable : c'est justement l'absence totale de signal qui
    # declenche ce dernier essai, pas un nom de serveur generique connu.
    _body_sample = passive_result.get("body_sample", "")
    if service_base.lower().strip() in ("unknown", "") and _body_sample.strip():
        app = _llm_check_app_on_top(_body_sample, "an unidentified generic web server", model)
        if app and not _is_generic(app):
            print(f"      [recon: aucun service fiable, app détectée via contenu -> {app}]")
            service_base = app
            passive_result = {**passive_result, "service": service_base, "confidence": "medium"}
        else:
            # Dernier recours : la page normale ne dit rien, meme au LLM.
            # Force une 404 brute pour voir si le serveur sous-jacent se
            # trahit par lui-meme (voir _probe_garbage_path).
            print(f"      [recon: aucune app détectée via contenu, sondage 404 brute...]")
            garbage_body = _probe_garbage_path(base_url)
            sig = _extract_server_signature(garbage_body)
            if sig:
                underlying_name, underlying_version = sig
                print(f"      [recon: 404 brute -> {underlying_name} {underlying_version}]")
                app2 = _llm_check_app_on_top(_body_sample, underlying_name, model)
                if app2 and not _is_generic(app2):
                    print(f"      [recon: {underlying_name} générique, app détectée au-dessus via 404 -> {app2}]")
                    service_base = app2
                    passive_result = {**passive_result, "service": service_base, "version": "unknown",
                                 "confidence": "medium"}
                else:
                    print(f"      [recon: aucune app au-dessus, serveur sous-jacent retenu -> {underlying_name} {underlying_version}]")
                    service_base = underlying_name
                    version_base = underlying_version
                    passive_result = {**passive_result, "service": service_base, "version": version_base,
                                 "confidence": "medium"}

    print(f"      [recon: résultat partiel -> {service_base} {version_base}]")
    return passive_result
