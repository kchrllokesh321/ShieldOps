import subprocess
import json
import sys
import requests

def run_trivy(image):
    print(f"\n[shieldops] Scanning {image} ...\n")
    result = subprocess.run([
        "trivy", "image",
        "--format", "json",
        "--quiet",
        image
    ], capture_output=True, text=True)
    return json.loads(result.stdout)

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

def explain_cve(cve):
    prompt = (
        f"CVE: {cve['id']} in package {cve['pkg']}.\n"
        f"Description: {cve['desc']}\n\n"
        f"In exactly 2 short sentences: what can an attacker do? "
        f"Then in 1 sentence: what is the exact fix?"
    )
    try:
        resp = requests.post("http://ollama:11434/api/generate", json={
            "model": "qwen3.5:4b",
            "prompt": prompt,
            "stream": False
        }, timeout=60)
        return resp.json().get("response", "Could not explain.")
    except Exception as e:
        return f"AI unavailable: {e}"

def print_report(image, cves, security_score):
    criticals = [c for c in cves if c["severity"] == "CRITICAL"]
    highs     = [c for c in cves if c["severity"] == "HIGH"]
    mediums   = [c for c in cves if c["severity"] == "MEDIUM"]
    lows      = [c for c in cves if c["severity"] == "LOW"]

    print("=" * 60)
    print(f"  ShieldOps Security Report")
    print(f"  Image : {image}")
    status = "GOOD" if security_score >= 70 else "NEEDS ATTENTION"
    print(f"  Score : {security_score}/100  [{status}]")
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

if __name__ == "__main__":
    image = sys.argv[1] if len(sys.argv) > 1 else "alpine/ollama"
    data  = run_trivy(image)
    cves  = parse_cves(data)
    sec_score = score(cves)
    print_report(image, cves, sec_score)