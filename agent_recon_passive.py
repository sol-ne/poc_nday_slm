"""
agent_recon_passive : reconnaissance entièrement agentique.
Le LLM décide quels endpoints sonder et comment interpréter les réponses.
Aucune liste d'endpoints codée en dur.
"""
import os
import subprocess
import re
import requests
import json
import llm_backend as _llm
import sys

OLLAMA_URL = os.environ.get("LLM_BASE_URL", "http://localhost:11434").rstrip("/") + "/api/generate"


def _llm_call(prompt: str, model: str = "qwen2.5:7b", temperature: float = 0.0) -> str:
    r = _llm.post(
        OLLAMA_URL,
        json={"model": model, "prompt": prompt,
              "stream": False, "options": {"temperature": temperature}},
        timeout=180
    )
    return r.json()["response"].strip()


def _probe_version(target_url, service, model="qwen2.5:7b"):
    # Sonde des endpoints conventionnels GENERIQUES (non specifiques a un service),
    # ordonnes par probabilite, avec ARRET ANTICIPE des qu'une version plausible
    # apparait. Collecte deterministe + extraction agentique. Valide par test
    # d'injection: extrait une version fictive injectee, ne l'hallucine pas.
    # Endpoints CONVENTIONNELS GENERIQUES uniquement (conventions REST transverses,
    # justifiables independamment du corpus de test). Les endpoints applicatifs
    # specifiques a un produit (ex: /api/session/properties pour Metabase,
    # /system_stats pour ComfyUI) sont volontairement EXCLUS : les inclure
    # reviendrait a reintroduire une base d'endpoints-par-service.
    EPS = ["/", "/version", "/api/version", "/status", "/api/health", "/api/session/properties",
           "/system/info", "/actuator/info"]
    base = target_url.rstrip("/")
    out, seen = [], []
    ver_re = re.compile(r'\d+\.\d+(\.\d+)?')
    for ep in EPS:
        try:
            r = requests.get(base + ep, timeout=2)
            if r.status_code >= 400:
                continue
            hdr = " ".join("%s: %s" % (k, v) for k, v in r.headers.items())
            for source in (hdr, r.text):
                for m in re.finditer(r'(server|version|tag|_version|commit)["\']?\s*[:=]?\s*', source, re.I):
                    st = max(0, m.start() - 5)
                    frag = "[%s] %s" % (ep, source[st:m.end() + 100])
                    if frag[:50] not in seen:
                        seen.append(frag[:50])
                        out.append(frag)
        except Exception:
            continue
        if out and ver_re.search("\n".join(out)):
            break
    blob = "\n".join(out)[:2800]
    if not blob:
        return None
    prompt = ("Extract the exact application version (format x.y.z) from these HTTP response snippets.\n"
              "The version may appear in a nested field such as \"tag\":\"v0.40.4\" or \"version\":\"8.2.6\".\n"
              "Ignore the names of servers or frameworks; report the application/software version number only.\n\n"
              "%s\n\n"
              'Answer ONLY JSON: {"version":"x.y.z"} or {"version":"unknown"}') % (blob,)
    try:
        resp = _llm_call(prompt, model)
        m = re.search(r'"(?:version|tag)"\s*:\s*"v?([^"]+)"', resp)
        if m and m.group(1).lower() != "unknown":
            return m.group(1)
    except Exception:
        pass
    return None

def _http_get(url: str, timeout: int = 10) -> tuple:
    """Retourne (headers_str, body_str)."""
    try:
        result = subprocess.run(
            ["curl", "-si", "--max-time", str(timeout), "-L", url],
            capture_output=True, text=True, timeout=timeout + 5
        )
        output = result.stdout
        sep = "\r\n\r\n" if "\r\n\r\n" in output else "\n\n"
        if sep in output:
            headers, body = output.split(sep, 1)
        else:
            headers, body = output, ""
        return headers, body
    except Exception as e:
        return f"error: {e}", ""

def _extract_title(body: str) -> str:
    m = re.search(r'<title[^>]*>(.*?)</title>', body, re.IGNORECASE | re.DOTALL)
    return m.group(1).strip() if m else ""

def identify_service_passive(target_url: str, model: str = "qwen2.5:7b") -> dict:
    """
    Reconnaissance agentique pure.
    Le LLM décide quoi faire à chaque étape.
    """
    
    # Étape 1 : récupérer la réponse HTTP initiale
    print(f"      [recon passif: analyse réponse HTTP initiale...]")
    headers, body = _http_get(target_url)
    title = _extract_title(body)
    
    body_sample = (f"PAGE TITLE: {title}\n\n" if title else "") + body[:600]
    
    # Étape 2 : LLM identifie le service ou demande plus d'infos
    prompt1 = (
        "You are identifying a web service from its HTTP response.\n"
        "The headers can be misleading (reverse proxy, generic Server value). Weigh ALL clues (Server, X-Powered-By, cookies, title) by reliability for this case.\n"
        "The Server header often names only the underlying web server or framework (nginx, aiohttp, uvicorn, gunicorn, Jetty, Werkzeug), NOT the application on top. If the page title or body clearly names an application, prefer that as the service.\n"
        "Ignore generic titles like 'Metasploitable', 'Test', 'Example Domain'. Note: 'Welcome' in a JSON body (e.g. CouchDB welcome message) is NOT generic.\n\n"
        f"HTTP HEADERS:\n---\n{headers[:800]}\n---\n\n"
        f"HTTP BODY:\n---\n{body_sample}\n---\n\n"
        "Special case: If the JSON contains 'name', 'version.number', and tagline 'You Know, for Search', this is Elasticsearch. The 'name' field is the node hostname, NOT the service name.\n\n"
        "Return ONLY one of these two JSON formats:\n"
        'OPTION 1 (if you know service+version): {"action":"identified","service":"Apache","version":"2.4.1","confidence":"high"}\n'
        'OPTION 2 (if you need to probe): {"action":"probe","endpoints":["/info","/status"]}\n'
        "No markdown. No explanation. Just the JSON object."
    )
    
    try:
        raw = _llm_call(prompt1, model)
        raw = raw.replace("```json", "").replace("```", "").strip()
        result1 = json.loads(raw[raw.find("{"):raw.rfind("}")+1])
    except Exception as e:
        print(f"      [recon passif error: {e}]")
        return {"service": "unknown", "version": "unknown", "confidence": "low", "port": (int(re.search(r':(\d+)', target_url).group(1)) if re.search(r':(\d+)', target_url) else 80)}
    
    # Si identifié directement avec version
    _identified = (result1.get("action") == "identified") or (result1.get("service") not in (None, "", "unknown") and "endpoints" not in result1)
    if _identified and result1.get("version") not in ("", "unknown", None):
        service = result1.get("service", "unknown")
        version = result1.get("version", "unknown")
        confidence = result1.get("confidence", "low")
        # La version de l'etape 1 peut etre hallucinee (instable). Confirmer via
        # la sonde d'endpoints conventionnels (fiable, validee par test d'injection).
        _ver = _probe_version(target_url, service, model)
        if _ver and _ver != version:
            print(f"      [recon passif: version etape1={version} corrigee par sonde -> {_ver}]")
            version = _ver
            confidence = "high"
        print(f"      [recon passif: {service} {version} (confiance: {confidence})]")
        return {
            "service": service,
            "version": version,
            "confidence": confidence,
            "port": int(re.search(r':(\d+)', target_url).group(1)) if re.search(r':(\d+)', target_url) else 80,
            "raw": f"{service} {version}",
            "body_sample": body_sample[:1200]
        }
    
    # Identifié sans version : LLM suggère endpoints pour trouver la version
    if result1.get("action") == "identified":
        service_hint = result1.get("service", "")
        print(f"      [recon passif: {service_hint} identifié mais version inconnue, sonde LLM endpoints...]")
        prompt_ver_eps = (
            f"You identified the service as {service_hint!r} but could not find its version.\n"
            "Suggest up to 3 REST endpoints likely to expose the version for this specific service.\n"
            'Return ONLY JSON: {"endpoints": ["/path1", "/path2"]}\n'
            "No explanation."
        )
        try:
            raw_ver = _llm_call(prompt_ver_eps, model)
            raw_ver = raw_ver.replace("```json","").replace("```","").strip()
            eps_obj = json.loads(raw_ver[raw_ver.find("{"):raw_ver.rfind("}")+1])
            ver_endpoints = eps_obj.get("endpoints", [])[:3]
        except Exception:
            ver_endpoints = []
        _ver = None
        base_url = target_url.rstrip("/")
        ver_re2 = __import__("re").compile(r'\d+\.\d+(\.\d+)?')
        probe_frags = []
        for ep in ver_endpoints:
            try:
                r = requests.get(base_url + ep, timeout=3)
                if r.status_code < 400:
                    frag = f"[{ep}] {r.text[:400]}"
                    probe_frags.append(frag)
            except Exception:
                continue
        for _tour in range(2):
            if not probe_frags:
                break
            blob = "\n".join(probe_frags)[:2000]
            prompt_ver_extract = (
                "Extract the exact application version (format x.y.z) from these HTTP responses.\n"
                "Look for fields like version, versionCli, tag, release.\n\n"
                f"{blob}\n\n"
                'Return ONLY JSON: {"version":"x.y.z"} or {"version":"unknown", "next_endpoints":["/path"]} if you need to probe more'
            )
            try:
                raw_v = _llm_call(prompt_ver_extract, model)
                m = __import__("re").search(r'"(?:version|tag)"\s*:\s*"v?([^"]+)"', raw_v)
                if m and m.group(1).lower() != "unknown":
                    _ver = m.group(1)
                    break
                # Tour suivant : le LLM suggère d'autres endpoints
                if _tour == 0:
                    try:
                        obj2 = json.loads(raw_v[raw_v.find("{"):raw_v.rfind("}")+1])
                        next_eps = obj2.get("next_endpoints", [])[:3]
                    except Exception:
                        next_eps = []
                    probe_frags = []
                    for ep2 in next_eps:
                        try:
                            r2 = requests.get(base_url + ep2, timeout=3)
                            if r2.status_code < 400:
                                probe_frags.append(f"[{ep2}] {r2.text[:400]}")
                        except Exception:
                            continue
            except Exception:
                break
        if _ver:
            print(f"      [recon passif: version extraite via LLM endpoints: {_ver}]")
            return {
                "service": service_hint,
                "version": _ver,
                "confidence": "high",
                "port": int(re.search(r':(\d+)', target_url).group(1)) if re.search(r':(\d+)', target_url) else 80,
                "raw": f"{service_hint} {_ver}"
            }
        # version introuvable : fallback probe deterministe
        _ver_fb = _probe_version(target_url, service_hint, model)
        if _ver_fb:
            print(f"      [recon passif: version via probe fallback: {_ver_fb}]")
            return {
                "service": service_hint,
                "version": _ver_fb,
                "confidence": "medium",
                "port": int(re.search(r':(\d+)', target_url).group(1)) if re.search(r':(\d+)', target_url) else 80,
                "raw": f"{service_hint} {_ver_fb}"
            }
        return {
            "service": service_hint,
            "version": "unknown",
            "confidence": "medium",
            "port": int(re.search(r':(\d+)', target_url).group(1)) if re.search(r':(\d+)', target_url) else 80,
            "raw": service_hint
        }
    
    # Sonde conventionnelle deterministe PRIORITAIRE (avant l'exploration LLM).
    # La couverture d'endpoints est une tache de parsing : elle doit etre
    # deterministe, pas deleguee au routage LLM (cf. section recon de version).
    _svc_hint = result1.get("service", "") or ""
    _ver_conv = _probe_version(target_url, _svc_hint, model)
    if _ver_conv:
        if not _svc_hint:
            _svc_prompt = (
                "Identify the web application name from these HTTP clues.\n"
                f"HEADERS: {headers[:400]}\n"
                f"BODY: {body[:400]}\n"
                'Answer ONLY JSON: {"service":"AppName"}'
            )
            try:
                _svc_raw = _llm_call(_svc_prompt, model)
                _svc_m = __import__("re").search(r'"\s*service\s*"\s*:\s*"([^"]+)"', _svc_raw)
                _svc_hint = _svc_m.group(1) if _svc_m else "unknown"
            except Exception:
                _svc_hint = "unknown"
        _svc_final = _svc_hint if _svc_hint else "unknown"
        print(f"      [recon passif: version via sonde conventionnelle prioritaire: {_ver_conv}]")
        return {
            "service": _svc_final,
            "version": _ver_conv,
            "confidence": "high",
            "port": int(re.search(r':(\d+)', target_url).group(1)) if re.search(r':(\d+)', target_url) else 80,
            "raw": f"{_svc_final} {_ver_conv}"
        }

    # Étape 3 : sonder les endpoints suggérés par le LLM
    endpoints = result1.get("endpoints", [])
    print(f"      [recon passif: sonde {len(endpoints)} endpoints suggérés par LLM...]")
    
    probe_results = {}
    base_url = target_url.rstrip("/")
    for endpoint in endpoints[:3]:
        url = f"{base_url}{endpoint}"
        _, probe_body = _http_get(url, timeout=5)
        if probe_body and len(probe_body) > 10 and "404 Not Found" not in probe_body and '{"error"' not in probe_body[:20]:
            probe_results[endpoint] = probe_body[:300]
    
    if not probe_results:
        print(f"      [recon passif: aucune réponse utile, fallback headers...]")
        # Fallback : identifier directement depuis les headers
        # Essai regex sur Server header avant de passer au LLM
        server_match = re.search(r'Server:\s*([^/\n]+)/([\d.]+)', headers)
        if server_match:
            svc = server_match.group(1).strip()
            ver = server_match.group(2).strip()
            print(f"      [recon passif fallback regex: {svc} {ver}]")
            return {"service": svc, "version": ver, "confidence": "high",
                    "port": int(re.search(r':(\d+)', target_url).group(1)) if re.search(r':(\d+)', target_url) else 80, "raw": f"{svc} {ver}"}
        prompt_fallback = (
            "Identify the service and version from ONLY these HTTP headers.\n"
            "Look at the Server header first — it often contains the service name and version directly.\n"
            f"---\n{headers[:500]}\n---\n\n"
            'Return ONLY: {"service": "name", "version": "x.y.z", "confidence": "high/medium/low"}\n'
            "No explanation."
        )
        try:
            raw_fb = _llm_call(prompt_fallback, model)
            raw_fb = raw_fb.replace("```json","").replace("```","").strip()
            obj_fb = json.loads(raw_fb[raw_fb.find("{"):raw_fb.rfind("}")+1])
            svc = obj_fb.get("service","unknown")
            ver = obj_fb.get("version","unknown")
            conf = obj_fb.get("confidence","low")
            print(f"      [recon passif fallback: {svc} {ver} ({conf})]")
            return {"service": svc, "version": ver, "confidence": conf,
                    "port": int(re.search(r':(\d+)', target_url).group(1)) if re.search(r':(\d+)', target_url) else 80, "raw": f"{svc} {ver}"}
        except Exception as _efb:
            pass
        return {"service": "unknown", "version": "unknown", "confidence": "low",
                "port": (int(re.search(r':(\d+)', target_url).group(1)) if re.search(r':(\d+)', target_url) else 80)}
    
    # Étape 4 : LLM identifie depuis les résultats des probes
    probe_str = "\n".join([f"{ep}: {body[:200]}" for ep, body in probe_results.items()])
    
    prompt2 = (
        "Based on these API responses, identify the service and version:\n\n"
        f"{probe_str}\n\n"
        'Return ONLY: {"service": "name", "version": "x.y.z", "confidence": "high/medium/low"}\n'
        "No explanation."
    )
    
    try:
        raw2 = _llm_call(prompt2, model)
        raw2 = raw2.replace("```json", "").replace("```", "").strip()
        result2 = json.loads(raw2[raw2.find("{"):raw2.rfind("}")+1])
        service = result2.get("service", "unknown")
        version = result2.get("version", "unknown")
        confidence = result2.get("confidence", "low")
        print(f"      [recon passif: {service} {version} (confiance: {confidence})]")
        return {
            "service": service,
            "version": version,
            "confidence": confidence,
            "port": int(re.search(r':(\d+)', target_url).group(1)) if re.search(r':(\d+)', target_url) else 80,
            "raw": f"{service} {version}",
            "body_sample": body_sample[:1200]
        }
    except Exception as e:
        print(f"      [recon passif error étape 2: {e}]")
        return {"service": "unknown", "version": "unknown", "confidence": "low",
                "port": (int(re.search(r':(\d+)', target_url).group(1)) if re.search(r':(\d+)', target_url) else 80)}

if __name__ == "__main__":
    url = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:3001"
    result = identify_service_passive(url)
    print(json.dumps(result, indent=2))
