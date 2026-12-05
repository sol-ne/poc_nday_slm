"""
Chemins centralisés du pipeline.

Tout est dérivé du dossier du dépôt, avec surcharge possible par variable
d'environnement. Les bases de connaissances (vulhub_kb, nvd_cache) sont
bundlées dans ``data/``. Les CIBLES vulnérables (Vulhub, AutoPenBench,
ExploitDB) ne sont PAS bundlées : clonez-les et exportez les variables
``VULHUB_PATH`` / ``APB_PATH`` / ``EXPLOITDB_PATH`` (voir le README).
"""
import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
DATA_DIR = REPO_ROOT / "data"


def _envpath(var, default):
    v = os.environ.get(var)
    return Path(v).expanduser() if v else Path(default)


# --- Sorties et caches (dans le dépôt par défaut, créés au besoin) ---
LOGS_DIR = _envpath("SLM_LOGS_DIR", REPO_ROOT / "logs")
CACHE_DIR = _envpath("SLM_CACHE_DIR", REPO_ROOT / "cache")
for _d in (LOGS_DIR, CACHE_DIR):
    _d.mkdir(parents=True, exist_ok=True)

# --- Bases de connaissances bundlées (data/) ---
VULHUB_KB = DATA_DIR / "vulhub_kb.json"
VULHUB_KB_EXT = DATA_DIR / "vulhub_kb_extended.json"
NVD_CACHE = DATA_DIR / "nvd_cache.json"

# --- Cibles externes : PRÉREQUIS, à cloner puis exporter ces variables ---
VULHUB_PATH = _envpath("VULHUB_PATH", Path.home() / "vulhub")
APB_PATH = _envpath("APB_PATH", Path.home() / "auto-pen-bench")
EXPLOITDB_PATH = _envpath("EXPLOITDB_PATH", Path.home() / "exploitdb")
