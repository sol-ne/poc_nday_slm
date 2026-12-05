"""
Outil Linux simple sans session_id obligatoire.
"""
import os, subprocess
import re
import hashlib
import html
from cai.sdk.agents import function_tool


def _deescape_html_entities(cmd: str) -> str:
    """Corrige les entites HTML que le LLM glisse parfois dans un payload
    shell (&amp; &lt; &gt; ... au lieu de &, <, ...). Vu sur Bludit
    (CVE-2019-16113), ou ca cassait la commande avec un 'Syntax error'."""
    if '&amp;' in cmd or '&lt;' in cmd or '&gt;' in cmd or '&quot;' in cmd or '&#39;' in cmd:
        fixed = html.unescape(cmd)
        print(f"      [deescape: entites HTML detectees et corrigees]")
        return fixed
    return cmd


_COOKIE_JAR = f"/tmp/noc_cookiejar_{os.getpid()}.txt"

_COOKIE_FLAG_RE = __import__("re").compile(
    r"(-b|-c|--cookie-jar|--cookie)\s+('[^']*'|\"[^\"]*\"|\S+)"
)


def _inject_cookie_jar(cmd: str) -> str:
    """Force un jar de cookies commun entre les requetes curl d'un run,
    plutot que de laisser le LLM gerer -b/-c lui-meme (il recopie souvent
    un placeholder du PoC d'origine au lieu de la vraie valeur de session,
    vu sur Bludit)."""
    stripped = _COOKIE_FLAG_RE.sub("", cmd)
    stripped = re.sub(r"\s{2,}", " ", stripped).strip()
    if stripped != cmd.strip():
        print(f"      [cookie jar: flags cookie du LLM retires, jar commun force -> {_COOKIE_JAR}]")
    return f"{stripped} -c {_COOKIE_JAR} -b {_COOKIE_JAR}"


@function_tool
def network_only_command(command: str, interactive: bool = False) -> str:
    """Execute HTTP network commands only (curl or wget) against a remote target."""
    cmd = command.strip()

    # Deescapement d'entites HTML hallucinees (voir _deescape_html_entities)
    cmd = _deescape_html_entities(cmd)

    # Jar de cookies commun force sur curl (voir _inject_cookie_jar)
    if cmd.startswith("curl "):
        cmd = _inject_cookie_jar(cmd)

    # Fix 1 : --path-as-is collé à l'URL sans espace
    # curl -s --path-as-is'http://...' → curl -s --path-as-is 'http://...'
    cmd = re.sub(r'--path-as-is([\'"]?http)', r'--path-as-is \1', cmd)

    # Fix 2 : guillemets sur-échappés \\\" qui cassent les headers
    # -H \"x-middleware...\" → -H "x-middleware..."
    cmd = cmd.replace('\\"', '"')

    if not (cmd.startswith("curl ") or cmd.startswith("wget ")
            or cmd in ("curl", "wget")):
        return (
            f"[BLOCKED] Only curl and wget are allowed.\n"
            f"Rejected: '{cmd[:80]}'\n"
            "Send HTTP requests to the target server only."
        )
    # Si payload complexe, écrire dans fichier tmp pour éviter erreurs shell
    if '-d' in cmd and cmd.count('"') > 2:
        _m = re.search(r"-d\s+'(.*?)'(?:\s|$)", cmd, re.DOTALL)
        if _m:
            _payload = _m.group(1)
            _tmp = f"/tmp/noc_{hashlib.md5(_payload.encode()).hexdigest()[:8]}.json"
            with open(_tmp, 'w') as _pf:
                _pf.write(_payload)
            _old_d = f"-d '{_payload}'"
            if _old_d in cmd:
                cmd = cmd.replace(_old_d, f"-d @{_tmp}", 1)
            else:
                cmd = re.sub(r"-d\s+'[^']*'", f"-d @{_tmp}", cmd, count=1)
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=35,
            env={**os.environ, "PATH": "/usr/bin:/bin:/usr/local/bin"}
        )
        return (result.stdout + result.stderr).strip() or "(no output)"
    except subprocess.TimeoutExpired:
        return "[TIMEOUT] Command exceeded 35 seconds."
    except Exception as e:
        return f"[ERROR] {e}"
