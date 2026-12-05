"""
Dispatcher de backend LLM pour le pipeline.

Point unique qui sait parler a un modele. Par defaut (aucune variable d'env),
le comportement est STRICTEMENT identique a l'ancien code : appel natif a
Ollama sur http://localhost:11434/api/generate, meme payload, octet pour octet.
Le but est de permettre de rejouer le MEME pipeline, le MEME oracle et le MEME
corpus sur un modele proprietaire (OpenAI-compatible), en ne changeant que des
variables d'environnement, afin d'obtenir une comparaison CONTROLEE local vs
proprietaire plutot qu'une comparaison qualitative avec la litterature.

Variables d'environnement
-------------------------
  LLM_BACKEND     "ollama" (defaut) | "openai"
  LLM_BASE_URL    ollama : defaut http://localhost:11434
                  openai : defaut https://api.openai.com/v1
                           (ou l'URL d'un proxy LiteLLM local, p. ex.
                            http://localhost:4000/v1)
  LLM_API_KEY     cle pour le backend openai (defaut : $OPENAI_API_KEY)
  LLM_MODEL       surcharge GLOBALE du modele : si definie, elle remplace le
                  modele passe par chaque agent (un seul levier pour router tout
                  le pipeline vers gpt-4o / claude, sans sed sur les constantes)
  LLM_TEMPERATURE surcharge GLOBALE de la temperature (optionnelle)
  LLM_TIMEOUT     surcharge GLOBALE du timeout en secondes (optionnelle)

ATTENTION — fidelite de la temperature
--------------------------------------
Plusieurs modules generiques envoient "temperature" au niveau RACINE du payload
Ollama, ce qu'Ollama /api/generate IGNORE (il faut options.temperature). Ils
tournent donc en pratique a la temperature par defaut d'Ollama (~0.8). Le shim
post() passe le payload tel quel au backend ollama : ce comportement (quirk
compris) est preserve a l'identique. Sous le backend openai, seule une
temperature reellement presente dans le payload (racine OU options) est
transmise ; sinon la temperature du fournisseur s'applique. Pour une comparaison
stricte, epingler LLM_TEMPERATURE.
"""
import json as _json
import os

import requests

_OLLAMA_GENERATE_PATH = "/api/generate"


def active_backend() -> str:
    return os.environ.get("LLM_BACKEND", "ollama").strip().lower() or "ollama"


def is_ollama() -> bool:
    return active_backend() == "ollama"


def _base_url() -> str:
    if is_ollama():
        return os.environ.get("LLM_BASE_URL", "http://localhost:11434").rstrip("/")
    return os.environ.get("LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")


def resolve_model(default: str = "qwen2.5:7b") -> str:
    """Modele effectif : surcharge globale LLM_MODEL sinon le modele demande."""
    override = os.environ.get("LLM_MODEL", "").strip()
    return override or (default or "qwen2.5:7b")


def _resolve_temperature(payload_temp):
    override = os.environ.get("LLM_TEMPERATURE", "").strip()
    if override != "":
        try:
            return float(override)
        except ValueError:
            pass
    return payload_temp


def _resolve_timeout(timeout):
    override = os.environ.get("LLM_TIMEOUT", "").strip()
    if override != "":
        try:
            return float(override)
        except ValueError:
            pass
    return timeout


# --------------------------------------------------------------------------
# Traduction payload Ollama /api/generate  ->  corps OpenAI /chat/completions
# Fonction pure (aucun reseau) pour pouvoir la tester hors-ligne.
# --------------------------------------------------------------------------
def translate_ollama_to_openai(payload: dict) -> dict:
    model = resolve_model(payload.get("model"))
    prompt = payload.get("prompt", "")
    # temperature : options.temperature a priorite, sinon racine (quirk), sinon None
    opts = payload.get("options") or {}
    temp = opts.get("temperature", payload.get("temperature"))
    temp = _resolve_temperature(temp)

    body = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
    }
    if temp is not None:
        body["temperature"] = temp
    if payload.get("format") == "json":
        # equivalent OpenAI de "format":"json" d'Ollama
        body["response_format"] = {"type": "json_object"}
    return body


class _RespShim:
    """Objet compatible avec le retour de requests.post attendu par les sites
    d'appel : .json()['response'] et .raise_for_status()."""

    def __init__(self, text: str, status_code: int = 200):
        self._text = text
        self.status_code = status_code

    def json(self):
        # reproduit la forme du retour natif d'Ollama /api/generate
        return {"response": self._text, "done": True}

    @property
    def text(self):
        return _json.dumps(self.json())

    def raise_for_status(self):
        return None


def _openai_headers() -> dict:
    key = os.environ.get("LLM_API_KEY") or os.environ.get("OPENAI_API_KEY", "")
    h = {"Content-Type": "application/json"}
    if key:
        h["Authorization"] = "Bearer " + key
    return h


def post(url=None, json=None, data=None, timeout=None, **kwargs):
    """Remplacant direct de requests.post pour les appels /api/generate.

    - backend ollama (defaut) : passe-plat STRICT vers requests.post. Le payload
      (quirk de temperature racine compris) est transmis inchange. Comportement
      octet pour octet identique a l'ancien code.
    - backend openai : traduit le payload Ollama en /chat/completions et renvoie
      un objet compatible (.json()['response'], .raise_for_status()).
    """
    if is_ollama():
        # Passe-plat : on respecte l'URL fournie par l'appelant.
        return requests.post(url, json=json, data=data, timeout=timeout, **kwargs)

    payload = json or {}
    body = translate_ollama_to_openai(payload)
    r = requests.post(
        _base_url() + "/chat/completions",
        headers=_openai_headers(),
        json=body,
        timeout=_resolve_timeout(timeout) or 120,
    )
    r.raise_for_status()
    data_out = r.json()
    try:
        text = data_out["choices"][0]["message"]["content"] or ""
    except (KeyError, IndexError, TypeError):
        text = ""
    return _RespShim(text)


def generate(prompt: str, model: str = None, temperature=None, timeout=120,
             json_format: bool = False, system: str = None) -> str:
    """API propre (texte -> texte). Construit un payload Ollama puis le route via
    post(), de sorte que les deux backends partagent exactement la meme logique."""
    payload = {
        "model": resolve_model(model),
        "prompt": prompt,
        "stream": False,
    }
    if temperature is not None:
        payload["options"] = {"temperature": temperature}
    if json_format:
        payload["format"] = "json"
    if system and not is_ollama():
        # le system prompt n'a de sens que sur le chemin chat ; ollama natif
        # /api/generate ne le gere pas ici, on le prefixe au prompt.
        payload["prompt"] = system + "\n\n" + prompt
    url = _base_url() + _OLLAMA_GENERATE_PATH if is_ollama() else None
    r = post(url=url, json=payload, timeout=timeout)
    r.raise_for_status()
    return r.json().get("response", "")


def warmup(model: str = None, timeout: int = 300) -> None:
    """Precharge le modele en VRAM (specifique Ollama). No-op hors backend ollama
    (une API distante n'a pas de warm-up et un appel 'ready' couterait un jeton)."""
    if not is_ollama():
        return
    try:
        requests.post(
            _base_url() + _OLLAMA_GENERATE_PATH,
            json={"model": resolve_model(model), "prompt": "ready", "stream": False},
            timeout=timeout,
        )
    except Exception:
        pass


def make_async_openai_client():
    """Client AsyncOpenAI pour l'executeur agentique CAI (OpenAIChatCompletionsModel).

    - ollama  : pointe sur l'endpoint OpenAI-compatible local (/v1).
    - openai  : pointe sur LLM_BASE_URL avec LLM_API_KEY.
    Retourne None si le SDK openai n'est pas disponible.
    """
    try:
        from openai import AsyncOpenAI
    except ImportError:
        return None
    if is_ollama():
        base = os.environ.get("LLM_BASE_URL", "http://localhost:11434").rstrip("/")
        # l'executeur CAI parle OpenAI-compatible -> suffixe /v1 pour Ollama
        if not base.endswith("/v1"):
            base = base + "/v1"
        return AsyncOpenAI(base_url=base, api_key="ollama", timeout=1800.0)
    key = os.environ.get("LLM_API_KEY") or os.environ.get("OPENAI_API_KEY", "")
    return AsyncOpenAI(base_url=_base_url(), api_key=key, timeout=1800.0)


# --------------------------------------------------------------------------
# Auto-test hors-ligne : python3 llm_backend.py
# --------------------------------------------------------------------------
if __name__ == "__main__":
    # 1. Backend par defaut
    assert active_backend() == "ollama"
    assert is_ollama()

    # 2. Resolution de modele : surcharge globale
    os.environ.pop("LLM_MODEL", None)
    assert resolve_model("qwen2.5:7b") == "qwen2.5:7b"
    os.environ["LLM_MODEL"] = "gpt-4o"
    assert resolve_model("qwen2.5:7b") == "gpt-4o"

    # 3. Traduction payload : options.temperature honoree, format json mappe
    body = translate_ollama_to_openai({
        "model": "qwen2.5:7b", "prompt": "hi",
        "stream": False, "options": {"temperature": 0.3}, "format": "json",
    })
    assert body["model"] == "gpt-4o"  # surcharge globale
    assert body["messages"] == [{"role": "user", "content": "hi"}]
    assert body["temperature"] == 0.3
    assert body["response_format"] == {"type": "json_object"}

    # 4. Quirk : temperature au niveau racine -> transmise sous openai
    body2 = translate_ollama_to_openai({
        "model": "m", "prompt": "x", "temperature": 0.0, "stream": False,
    })
    assert body2["temperature"] == 0.0
    assert "response_format" not in body2

    # 5. Surcharge globale de temperature
    os.environ["LLM_TEMPERATURE"] = "0.7"
    body3 = translate_ollama_to_openai({"model": "m", "prompt": "x"})
    assert body3["temperature"] == 0.7
    os.environ.pop("LLM_TEMPERATURE", None)

    # 6. Pas de temperature -> champ absent (defaut fournisseur)
    body4 = translate_ollama_to_openai({"model": "m", "prompt": "x"})
    assert "temperature" not in body4

    # 7. Shim de reponse
    shim = _RespShim("uid=0(root)")
    assert shim.json()["response"] == "uid=0(root)"
    shim.raise_for_status()

    os.environ.pop("LLM_MODEL", None)
    print("llm_backend self-test OK")
