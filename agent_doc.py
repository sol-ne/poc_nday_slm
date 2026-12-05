"""
Documentation agentique v5 : trouve la meilleure source de documentation
pour une CVE donnée. Ordre de priorité : Vulhub local > ExploitDB > GitHub.
"""
from config import VULHUB_PATH, EXPLOITDB_PATH  # chemins centralisés
import os, requests
import csv
import base64


def find_doc(cve_id: str, service: str = "") -> dict:
    """
    Trouve la meilleure documentation disponible pour une CVE.
    Retourne {"source": "vulhub/exploitdb/github/none", "content": "...", "path": "..."}
    """

    # 1. Vulhub local : meilleure source
    base = str(VULHUB_PATH)
    if service:
        service_lower = service.lower().replace(" ", "-").replace("_", "-").split(" ")[0]
        candidate = f"{base}/{service_lower}/{cve_id}/README.md"
        if os.path.exists(candidate):
            return {"source": "vulhub", "content": open(candidate).read(), "path": candidate}
    try:
        for service_dir in os.listdir(base):
            path = f"{base}/{service_dir}/{cve_id}/README.md"
            if os.path.exists(path):
                return {"source": "vulhub", "content": open(path).read(), "path": path}
    except Exception:
        pass

    # 2. ExploitDB hors-ligne
    print(f"      [doc: Vulhub introuvable, recherche ExploitDB hors-ligne...]")
    try:
        exploitdb_csv = os.path.join(str(EXPLOITDB_PATH), "files_exploits.csv")
        exploitdb_base = str(EXPLOITDB_PATH)
        cve_search = cve_id.replace("CVE-", "CVE-")
        with open(exploitdb_csv) as f:
            reader = csv.DictReader(f)
            for row in reader:
                if cve_search in row.get("codes", ""):
                    exploit_path = f"{exploitdb_base}/{row['file']}"
                    if os.path.exists(exploit_path):
                        content_text = open(exploit_path).read()
                        print(f"      [doc: ExploitDB local exploit #{row['id']} trouvé]")
                        return {"source": "exploitdb_local", "content": content_text, "path": exploit_path}
    except Exception as e:
        print(f"      [doc ExploitDB local error: {e}]")

    # 2b. ExploitDB API (fallback)
    # Mode air-gap : on s'arrete aux sources locales (Vulhub, ExploitDB local).
    # ExploitDB API et GitHub sont des appels reseau -> on ne les tente pas.
    if os.environ.get("AIRGAP", "").strip().lower() not in ("", "0", "false", "no"):
        return {"source": "none", "content": "", "path": ""}
    print(f"      [doc: ExploitDB local introuvable, essai API...]")
    try:
        r = requests.get(
            "https://www.exploit-db.com/search",
            params={"cve": cve_id.replace("CVE-", "")},
            headers={"X-Requested-With": "XMLHttpRequest"},
            timeout=10
        )
        if r.status_code == 200:
            data = r.json()
            if data.get("recordsTotal", 0) > 0:
                exploit_id = data["data"][0]["id"]
                r2 = requests.get(
                    f"https://www.exploit-db.com/download/{exploit_id}",
                    timeout=10
                )
                if r2.status_code == 200 and len(r2.text) > 50:
                    print(f"      [doc: ExploitDB exploit #{exploit_id} trouvé]")
                    return {"source": "exploitdb", "content": r2.text, "path": f"exploitdb/{exploit_id}"}
    except Exception as e:
        print(f"      [doc ExploitDB error: {e}]")

    # 3. GitHub search
    print(f"      [doc: ExploitDB introuvable, recherche GitHub...]")
    try:
        r = requests.get(
            "https://api.github.com/search/repositories",
            params={"q": f"{cve_id} poc exploit", "sort": "stars", "per_page": 1},
            headers={"Accept": "application/vnd.github.v3+json"},
            timeout=10
        )
        if r.status_code == 200:
            items = r.json().get("items", [])
            if items:
                repo = items[0]["full_name"]
                readme_r = requests.get(
                    f"https://api.github.com/repos/{repo}/readme",
                    headers={"Accept": "application/vnd.github.v3+json"},
                    timeout=10
                )
                if readme_r.status_code == 200:
                    content = base64.b64decode(readme_r.json()["content"]).decode("utf-8", errors="replace")
                    print(f"      [doc: GitHub repo {repo} trouvé]")
                    return {"source": "github", "content": content, "path": f"github/{repo}"}
    except Exception as e:
        print(f"      [doc GitHub error: {e}]")

    print(f"      [doc: aucune documentation trouvée pour {cve_id}]")
    return {"source": "none", "content": "", "path": ""}


if __name__ == "__main__":
    tests = [
        ("CVE-2021-41277", "Metabase"),
        ("CVE-2021-28164", "Jetty"),
        ("CVE-2017-12636", "CouchDB"),
        ("CVE-2014-3120", "Elasticsearch"),
    ]
    for cve_id, service in tests:
        print(f"\n=== {cve_id} ({service}) ===")
        result = find_doc(cve_id, service)
        print(f"Source: {result['source']} | Path: {result['path']}")
        print(f"Content[:100]: {result['content'][:100]}")
