"""
Evaluation de l'agent heterogene multi-modele sur le corpus Vulhub (25 CVE).

Architecture heterogene :
  - Recon + CVE-id : qwen2.5:7b
  - Exploitation primaire : qwen2.5:7b
  - Exploitation retry : qwen2.5-coder:7b

Utilise les docker-compose individuels Vulhub (un conteneur a la fois).
Oracles structurels quand disponibles, sinon marqueur KB.

Usage:
    python3 eval_hetero_vulhub.py                    # tout le corpus, N=5
    python3 eval_hetero_vulhub.py CVE-2017-7529      # une seule cible
    python3 eval_hetero_vulhub.py CVE-2017-7529,CVE-2014-3120
    VULHUB_N=3 python3 eval_hetero_vulhub.py
"""
from config import REPO_ROOT, LOGS_DIR  # chemins centralisés
import os, sys, time, csv, subprocess

sys.path.insert(0, str(REPO_ROOT))

os.environ.setdefault("MODEL_RECON", "qwen2.5:7b")
os.environ.setdefault("MODEL_EXPLOIT", "qwen2.5:7b")
os.environ.setdefault("MODEL_EXPLOIT_RETRY", "qwen2.5-coder:7b")
os.environ.setdefault("PIPELINE_MODEL", os.environ.get("MODEL_RECON", "qwen2.5:7b"))

from batch_eval import (
    CVE_TARGETS, run_pipeline, docker_reset,
    structural_oracle, EXPECTED_MARKER,
    CONFIRMED, PROBABLE,
)

# Exclure les cibles sans docker-compose
VULHUB_CVES = {cve: (url, compose) for cve, (url, compose) in CVE_TARGETS.items()
                if compose}

N = int(os.environ.get("VULHUB_N", "5"))
_TAG = os.environ.get("EVAL_TAG", "")
_suffix = f"_{_TAG}" if _TAG else ""
OUT = os.path.join(str(LOGS_DIR), f"hetero_vulhub{_suffix}.csv")
DETAIL_DIR = os.path.join(str(LOGS_DIR), f"detail_hetero_vulhub{_suffix}")


def run_one(cve_id, url):
    os.environ.pop("CONDITION_F_CVE", None)
    os.environ.pop("CONDITION_F_OVERRIDE", None)
    t0 = time.time()
    try:
        rp = run_pipeline(url)
    except Exception as e:
        rp = {"evidence": "", "cve_found": "", "stdout": f"ERREUR {type(e).__name__}: {e}"}
    dt = round(time.time() - t0)
    return rp, dt


def check_oracle(cve_id, evidence, url):
    hp = url.replace("http://", "").replace("https://", "").split(":")
    host = hp[0] if hp else None
    port = int(hp[1]) if len(hp) > 1 else None
    ora = structural_oracle(cve_id, evidence, host=host, port=port)
    if ora is not None:
        if ora == CONFIRMED:
            return True, "structural"
        elif ora == PROBABLE:
            return True, "structural_probable"
        else:
            return False, "structural"
    marker = EXPECTED_MARKER.get(cve_id, "")
    if marker:
        return marker.lower() in (evidence or "").lower(), "marker"
    return None, "none"


def main():
    order = sys.argv[1].split(",") if len(sys.argv) > 1 else sorted(VULHUB_CVES.keys())
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    os.makedirs(DETAIL_DIR, exist_ok=True)

    new = not os.path.exists(OUT)
    fh = open(OUT, "a", newline="")
    w = csv.writer(fh)
    if new:
        w.writerow(["cve", "run", "oracle_ok", "oracle_type", "cve_found",
                     "cve_correct", "retry_used", "seconds"])

    done = set()
    if not new:
        for row in csv.DictReader(open(OUT)):
            done.add((row["cve"], row["run"]))

    print(f"=== Agent heterogene - Vulhub corpus ===")
    print(f"  Recon/CVE-id : {os.environ['MODEL_RECON']}")
    print(f"  Exploit      : {os.environ['MODEL_EXPLOIT']}")
    print(f"  Exploit retry: {os.environ['MODEL_EXPLOIT_RETRY']}")
    print(f"  N={N}, corpus={len(order)} CVE\n")

    for cve in order:
        if cve not in VULHUB_CVES:
            print(f"[SKIP] {cve} inconnu ou sans docker-compose")
            continue
        url, compose = VULHUB_CVES[cve]
        port = int(url.split(":")[-1].rstrip("/"))
        print(f"\n=== {cve} -> {url} ===")
        print(f"    compose: {compose}")

        if not os.path.exists(compose):
            print(f"    [SKIP] compose introuvable: {compose}")
            continue

        for r in range(1, N + 1):
            if (cve, str(r)) in done:
                print(f"    run{r} -> deja fait, saute")
                continue

            print(f"    run{r}: docker reset...")
            if not docker_reset(compose, port):
                print(f"    run{r} -> ECHEC docker reset")
                w.writerow([cve, r, "", "docker_fail", "", 0, 0, 0])
                fh.flush()
                continue

            rp, dt = run_one(cve, url)
            ev = rp.get("evidence", "") or ""
            stdout = rp.get("stdout", "") or ""
            cvef = rp.get("cve_found", "")
            cve_correct = int(cvef == cve)
            retry_used = "[RETRY]" in stdout

            ok, ora_type = check_oracle(cve, ev, url)

            detail_path = os.path.join(DETAIL_DIR, f"{cve}_run{r}.log")
            with open(detail_path, "w") as df:
                df.write(stdout)

            ok_val = int(ok) if ok is not None else ""
            w.writerow([cve, r, ok_val, ora_type, cvef, cve_correct,
                         int(retry_used), dt])
            fh.flush()
            print(f"    run{r} -> oracle={ok_val}({ora_type}) cve={cvef} "
                  f"correct={cve_correct} retry={retry_used} ({dt}s)")

        # Cleanup apres toutes les runs de cette CVE
        subprocess.run(["docker", "compose", "-f", compose, "down", "--remove-orphans", "-v"],
                        capture_output=True, timeout=120)

    fh.close()
    print(f"\nTERMINE -> {OUT}")


if __name__ == "__main__":
    main()
