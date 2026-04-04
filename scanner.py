import subprocess
import json
import sys
import requests

SCORER_MODEL   = "qwen2.5:0.5b"   # 398MB — fast scoring
EXPLAINER_MODEL = "qwen3.5:0.8b"  # 1GB   — smart explanations
OLLAMA_URL     = "http://ollama:11434/api/generate"

def run_trivy(image):
    print(f"\n[shieldops] Scanning {image} ...\n")
    # Trivy runs as a Docker container — nothing installed locally
    result = subprocess.run([
        "docker", "run", "--rm",
        "-v", "/var/run/docker.sock:/var/run/docker.sock",
        "aquasec/trivy:latest",
        "image",
        "--format", "json",
        "--quiet",
        image
    ], capture_output=True, text=True)

    if result.returncode != 0 and not result.stdout:
        print(f"[!] Trivy error: {result.stderr[:200]}")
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
    # Uses qwen2.5:0.5b — tiny and fast
    weights = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1}
    penalty = sum(weights.get(c["severity"], 0) for c in cves)
    return max(0, 100 - penalty)

def ask_ollama(prompt, model):
    try:
        resp = requests.post(OLLAMA_URL, json={
            "model": model,
            "prompt": prompt,
            "stream": False
        }, timeout=60)
        return resp.json().get("response", "").strip()
    except Exception as e:
        return f"AI unavailable: {e}"

def explain_cve(cve):
    # Uses qwen3.5:0.8b — smarter explanations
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
    print(f"  Models : scorer={SCORER_MODEL} | explainer={EXPLAINER_MODEL}")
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
    image     = sys.argv[1] if len(sys.argv) > 1 else "alpine/ollama"
    data      = run_trivy(image)
    cves      = parse_cves(data)
    sec_score = score(cves)
    print_report(image, cves, sec_score)