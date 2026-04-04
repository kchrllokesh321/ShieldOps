import subprocess
import json
import sys
import os
import requests

SCORER_MODEL    = "qwen2.5:0.5b"
EXPLAINER_MODEL = "qwen3.5:0.8b"

OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "localhost")
OLLAMA_URL  = f"http://{OLLAMA_HOST}:11434/api/generate"

def run_trivy(image):
    print(f"\n[shieldops] Scanning {image} ...\n")
    result = subprocess.run([
        "trivy", "image",
        "--format", "json",
        "--quiet",
        "--timeout", "5m",
        image
    ], capture_output=True, text=True)

    if not result.stdout.strip():
        print(f"[!] Trivy error: {result.stderr[:300]}")
        sys.exit(1)

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        print("[!] Could not parse Trivy output")
        sys.exit(1)

def parse_cves(trivy_data):
    cves = []
    for result in trivy_data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            cves.append({
                "id":       vuln.get("VulnerabilityID", ""),
                "pkg":      vuln.get("PkgName", ""),
                "severity": vuln.get("Severity", "UNKNOWN"),
                "fixed":    vuln.get("FixedVersion", "not fixed"),
                "desc":     vuln.get("Description", "")[:300]
            })
    return cves

def score(cves):
    weights = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1}
    penalty = sum(weights.get(c["severity"], 0) for c in cves)
    return max(0, 100 - penalty)

def warmup_ollama():
    # Send a tiny request first to wake up the model
    # First call after idle can take 30-60s to load model into memory
    print("[shieldops] Warming up AI model...")
    try:
        requests.post(OLLAMA_URL, json={
            "model": EXPLAINER_MODEL,
            "prompt": "hi",
            "stream": False
        }, timeout=120)
    except Exception:
        pass  # Warmup failure is fine, real call will retry

def ask_ollama(prompt, model):
    try:
        resp = requests.post(OLLAMA_URL, json={
            "model": model,
            "prompt": prompt,
            "stream": False
        }, timeout=180)  # 3 minutes — enough for cold model load
        return resp.json().get("response", "").strip()
    except requests.exceptions.Timeout:
        return "AI timed out — Ollama may be loading model. Try again in 30 seconds."
    except Exception as e:
        return f"AI unavailable: {e}"

def explain_cve(cve):
    prompt = (
        f"CVE: {cve['id']} in package {cve['pkg']}.\n"
        f"Description: {cve['desc']}\n\n"
        f"In exactly 2 short sentences: what can an attacker do?\n"
        f"Then in 1 sentence: what is the exact fix?"
    )
    return ask_ollama(prompt, EXPLAINER_MODEL)

def print_report(image, cves, security_score):
    criticals = [c for c in cves if c["severity"] == "CRITICAL"]
    highs     = [c for c in cves if c["severity"] == "HIGH"]
    mediums   = [c for c in cves if c["severity"] == "MEDIUM"]
    lows      = [c for c in cves if c["severity"] == "LOW"]

    status = "GOOD" if security_score >= 70 else "NEEDS ATTENTION"

    print("=" * 60)
    print(f"  ShieldOps Security Report")
    print(f"  Image  : {image}")
    print(f"  Score  : {security_score}/100  [{status}]")
    print(f"  Scorer : {SCORER_MODEL} | Explainer: {EXPLAINER_MODEL}")
    print("=" * 60)
    print(f"  CRITICAL : {len(criticals)}")
    print(f"  HIGH     : {len(highs)}")
    print(f"  MEDIUM   : {len(mediums)}")
    print(f"  LOW      : {len(lows)}")
    print("=" * 60)

    if criticals:
        print("\n[CRITICAL CVEs — AI Explanations]\n")
        for cve in criticals[:3]:
            print(f"  {cve['id']} | {cve['pkg']} | fix: {cve['fixed']}")
            print(f"  AI: {explain_cve(cve)}")
            print()
    elif not cves:
        print("\n  No vulnerabilities found — image is clean!\n")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: shieldops scan <image>")
        print("Example: shieldops scan nginx:latest")
        sys.exit(1)

    if sys.argv[1] == "scan" and len(sys.argv) >= 3:
        image = sys.argv[2]
    else:
        image = sys.argv[1]

    data      = run_trivy(image)
    cves      = parse_cves(data)
    sec_score = score(cves)

    # Warm up model before explaining CVEs
    criticals = [c for c in cves if c["severity"] == "CRITICAL"]
    if criticals:
        warmup_ollama()

    print_report(image, cves, sec_score)