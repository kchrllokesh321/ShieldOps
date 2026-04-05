import subprocess
import json
import sys
import os
import re
import requests

MODEL = "qwen2.5:0.5b"

OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "localhost")
OLLAMA_URL  = f"http://{OLLAMA_HOST}:11434/api/generate"

def clean(text):
    text = re.sub(r'<\|[^>]+\|>', '', text)
    # Remove numbered list formatting like "1." "2." at start of lines
    text = re.sub(r'^\s*\d+\.\s*', '', text, flags=re.MULTILINE)
    # Collapse multiple blank lines
    text = re.sub(r'\n{2,}', ' ', text)
    return text.strip()

def run_trivy(image):
    print(f"[shieldops] Scanning {image}...", flush=True)
    result = subprocess.run([
        "trivy", "image",
        "--format", "json",
        "--quiet",
        "--timeout", "5m",
        image
    ], capture_output=True, text=True)
    if not result.stdout.strip():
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
                "desc":     vuln.get("Description", "")[:200]
            })
    return cves

def score(cves):
    weights = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1}
    penalty = sum(weights.get(c["severity"], 0) for c in cves)
    return max(0, 100 - penalty)

def ask_ollama(prompt):
    try:
        resp = requests.post(OLLAMA_URL, json={
            "model": MODEL,
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": 0.2,
                "num_predict": 80
            }
        }, timeout=45)
        raw = resp.json().get("response", "")
        return clean(raw)
    except requests.exceptions.Timeout:
        return "timed out"
    except KeyboardInterrupt:
        raise
    except Exception as e:
        return f"unavailable: {e}"

def explain_cve(cve):
    prompt = (
        f"CVE {cve['id']} affects {cve['pkg']}.\n"
        f"Info: {cve['desc']}\n\n"
        f"Reply in exactly 2 sentences only:\n"
        f"Sentence 1: What can an attacker do?\n"
        f"Sentence 2: What is the fix?\n"
        f"No numbering. No bullet points. Plain sentences only."
    )
    return ask_ollama(prompt)

def divider():
    print("-" * 60)

def print_section(label, color_label, cves, count):
    total = len(cves)
    show  = min(count, total)
    print(f"\n  {color_label} ({total} found)\n")

    for cve in cves[:show]:
        print(f"  CVE  : {cve['id']}")
        print(f"  Pkg  : {cve['pkg']}")
        print(f"  Fix  : {cve['fixed']}")
        explanation = explain_cve(cve)
        # Word wrap at 55 chars for clean output
        words = explanation.split()
        line = "  AI   : "
        for word in words:
            if len(line) + len(word) + 1 > 58:
                print(line)
                line = "           " + word + " "
            else:
                line += word + " "
        if line.strip():
            print(line)
        print()

    if total > show:
        ids = "  ".join(c['id'] for c in cves[show:show+3])
        more = total - show
        print(f"  ... and {more} more: {ids}{'  ...' if more > 3 else ''}\n")

def print_low(lows):
    total = len(lows)
    print(f"\n  LOW ({total} found — no AI needed)\n")
    for cve in lows[:6]:
        print(f"  {cve['id']}  |  {cve['pkg']}  |  fix: {cve['fixed']}")
    if total > 6:
        print(f"  ... and {total-6} more Low CVEs")
    print()

def print_report(image, cves, sec_score):
    criticals = [c for c in cves if c["severity"] == "CRITICAL"]
    highs     = [c for c in cves if c["severity"] == "HIGH"]
    mediums   = [c for c in cves if c["severity"] == "MEDIUM"]
    lows      = [c for c in cves if c["severity"] == "LOW"]

    status = "GOOD" if sec_score >= 70 else "NEEDS ATTENTION"

    print()
    print("=" * 60)
    print(f"  ShieldOps — Security Report")
    print(f"  Image  : {image}")
    print(f"  Score  : {sec_score}/100  [{status}]")
    print(f"  Model  : {MODEL}")
    print("=" * 60)
    print(f"  CRITICAL  {len(criticals):>4}  |  HIGH  {len(highs):>4}  |  MEDIUM  {len(mediums):>4}  |  LOW  {len(lows):>4}")
    print("=" * 60)

    if not cves:
        print("\n  No vulnerabilities found — image is clean!\n")
        return

    total = len(cves)
    if total > 500:
        c_exp, h_exp, m_exp = 1, 1, 0
    elif total > 100:
        c_exp, h_exp, m_exp = 2, 2, 1
    else:
        c_exp, h_exp, m_exp = 3, 3, 2

    print(f"\n  AI explanations powered by {MODEL}\n")
    divider()

    if criticals:
        print_section("CRITICAL", "CRITICAL", criticals, c_exp)
        divider()

    if highs:
        print_section("HIGH", "HIGH", highs, h_exp)
        divider()

    if mediums and m_exp > 0:
        print_section("MEDIUM", "MEDIUM", mediums, m_exp)
        divider()
    elif mediums:
        ids = "  ".join(c['id'] for c in mediums[:4])
        print(f"\n  MEDIUM ({len(mediums)} found — skipped for speed)")
        print(f"  {ids}{'  ...' if len(mediums) > 4 else ''}\n")
        divider()

    if lows:
        print_low(lows)
        divider()

    print()
    print("=" * 60)
    if criticals:
        print(f"  Action : Fix {len(criticals)} Critical CVEs immediately.")
    elif highs:
        print(f"  Action : Fix {len(highs)} High CVEs.")
    else:
        print(f"  Action : Review Medium CVEs.")
    print("=" * 60)
    print()

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: shieldops scan <image>")
        sys.exit(1)

    image = sys.argv[2] if sys.argv[1] == "scan" and len(sys.argv) >= 3 else sys.argv[1]

    try:
        data      = run_trivy(image)
        cves      = parse_cves(data)
        sec_score = score(cves)
        print_report(image, cves, sec_score)
    except KeyboardInterrupt:
        print("\n[shieldops] Cancelled.")
        sys.exit(0)